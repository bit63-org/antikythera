// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The host TPM proxy (.kiro/specs/helm-kvm-guests/ task 6): the command
// filter by command class, swtpm's control channel as Cloud Hypervisor
// speaks it, the listening socket, and every class of command against a
// real swtpm when one is installed.

#define BOOST_TEST_MODULE hull_tpm_proxy_test
#include <boost/test/unit_test.hpp>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "common/wire.hpp"
#include "hull/tpm_filter.hpp"
#include "hull/tpm_proxy.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
using ak::hull::TpmCtrl;
using ak::hull::TpmCtrlError;
using ak::hull::TpmDenied;
using ak::hull::TpmPolicy;
using ak::hull::TpmRefusal;
using ak::test::unit_timeout_seconds;

BOOST_TEST_DONT_PRINT_LOG_VALUE(TpmRefusal)
BOOST_TEST_DONT_PRINT_LOG_VALUE(TpmDenied)
BOOST_TEST_DONT_PRINT_LOG_VALUE(TpmCtrl)
BOOST_TEST_DONT_PRINT_LOG_VALUE(TpmCtrlError)

namespace {

namespace cc = ak::hull::tpm_cc;
namespace rh = ak::hull::tpm_rh;
using Bytes = std::vector<std::byte>;

struct TempDir {
    fs::path dir;
    TempDir() {
        std::string tmpl = (fs::temp_directory_path() / "ak-tpm-XXXXXX").string();
        BOOST_TEST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        dir = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    [[nodiscard]] auto path() const -> const fs::path& { return dir; }
};

constexpr TpmPolicy helm_range{.nv_first = 0x01C1'0000, .nv_last = 0x01C1'00FF};
constexpr std::uint32_t rs_pw = 0x4000'0009;

// A TPM command: header, handles, then (with sessions) one password
// session, then the parameters.
auto command(std::uint32_t code, std::vector<std::uint32_t> handles = {}, Bytes params = {},
             bool session = false) -> Bytes {
    Bytes body;
    ak::wire::Writer w{body};
    for (auto h : handles) {
        w.be32(h);
    }
    if (session) {
        w.be32(9);  // authorizationSize
        w.be32(rs_pw);
        w.be16(0);  // nonce
        w.u8(0);    // attributes
        w.be16(0);  // hmac
    }
    body.insert(body.end(), params.begin(), params.end());
    Bytes out;
    ak::wire::Writer h{out};
    h.be16(session ? 0x8002 : 0x8001);
    h.be32(static_cast<std::uint32_t>(10 + body.size()));
    h.be32(code);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

auto be16(std::uint16_t v) -> Bytes {
    Bytes b;
    ak::wire::Writer{b}.be16(v);
    return b;
}
auto be32(std::uint32_t v) -> Bytes {
    Bytes b;
    ak::wire::Writer{b}.be32(v);
    return b;
}
auto cat(std::initializer_list<Bytes> parts) -> Bytes {
    Bytes out;
    for (const auto& p : parts) {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

auto response_code(std::span<const std::byte> r) -> std::uint32_t {
    ak::wire::Reader rd{r};
    (void)rd.skip(6);
    return rd.be32().value_or(0xFFFF'FFFF);
}

// NV_DefineSpace(owner, auth "", public{index, SHA-256, owner/auth
// read+write, no policy, 32 bytes}).
auto define_space(std::uint32_t index) -> Bytes {
    const auto pub = cat({be32(index), be16(0x000B), be32(0x0006'0006), be16(0), be16(32)});
    return command(cc::nv_define_space, {rh::owner},
                   cat({be16(0), be16(static_cast<std::uint16_t>(pub.size())), pub}), true);
}

auto nv_write(std::uint32_t index, std::span<const std::byte> data) -> Bytes {
    Bytes p = be16(static_cast<std::uint16_t>(data.size()));
    p.insert(p.end(), data.begin(), data.end());
    p.insert(p.end(), {std::byte{0}, std::byte{0}});  // offset
    return command(cc::nv_write, {rh::owner, index}, p, true);
}

// CreatePrimary(hierarchy) of an ECC P-256 restricted decryption key.
auto create_primary(std::uint32_t hierarchy) -> Bytes {
    const auto pub = cat({be16(0x0023), be16(0x000B), be32(0x0003'0072), be16(0), be16(0x0006),
                          be16(128), be16(0x0043),  // AES-128-CFB
                          be16(0x0010), be16(0x0003), be16(0x0010), be16(0), be16(0)});
    return command(cc::create_primary, {hierarchy},
                   cat({be16(4), be16(0), be16(0),  // inSensitive: no auth, no data
                        be16(static_cast<std::uint16_t>(pub.size())), pub,
                        be16(0),    // outsideInfo
                        be32(0)}),  // creationPCR: none
                   true);
}

auto pcr_read_sha256(std::uint8_t pcr) -> Bytes {
    Bytes sel{std::byte{0}, std::byte{0}, std::byte{0}};
    sel.at(pcr / 8U) = std::byte{static_cast<unsigned char>(1U << (pcr % 8U))};
    return command(cc::pcr_read, {}, cat({be32(1), be16(0x000B), Bytes{std::byte{3}}, sel}));
}

auto pcr_extend(std::uint32_t pcr) -> Bytes {
    return command(cc::pcr_extend, {pcr}, cat({be32(1), be16(0x000B), Bytes(32, std::byte{1})}),
                   true);
}

auto check(const Bytes& c) {
    return ak::hull::check_tpm_command(c, helm_range);
}

auto denied(const Bytes& c) -> TpmDenied {
    auto r = check(c);
    BOOST_TEST_REQUIRE(!r.has_value());
    return r.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(filter)

BOOST_AUTO_TEST_CASE(reads_keys_quotes_and_sessions_pass,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(check(command(cc::get_random, {}, be16(16))).has_value());
    BOOST_TEST(check(pcr_read_sha256(11)).has_value());
    BOOST_TEST(check(create_primary(rh::owner)).has_value());
    BOOST_TEST(check(create_primary(rh::endorsement)).has_value());
    BOOST_TEST(check(create_primary(rh::null)).has_value());
    const auto q = check(command(cc::quote, {0x8000'0001}, {}, true));
    BOOST_TEST_REQUIRE(q.has_value());
    BOOST_TEST(q->handle_count == 1U);
    BOOST_TEST(q->handles[0] == 0x8000'0001U);
    // PolicySecret against the endorsement hierarchy, as the EK's policy is.
    BOOST_TEST(check(command(0x0151, {rh::endorsement, 0x0300'0000}, {}, true)).has_value());
    // A persistent EK may be used, not made.
    BOOST_TEST(check(command(0x0173, {0x8101'0001})).has_value());
    BOOST_TEST(denied(command(0x0120, {rh::owner, 0x8000'0000}, be32(0x8101'0002), true)).refusal ==
               TpmRefusal::command);
}

BOOST_AUTO_TEST_CASE(measurements_and_hierarchies_are_refused,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(denied(pcr_extend(11)).refusal == TpmRefusal::command);
    BOOST_TEST(denied(command(0x013C, {11}, be16(0), true)).refusal == TpmRefusal::command);
    BOOST_TEST(denied(command(cc::pcr_reset, {16}, {}, true)).refusal == TpmRefusal::command);
    // Clear, ClearControl, HierarchyControl, HierarchyChangeAuth, ChangeEPS,
    // ChangePPS, SetPrimaryPolicy, DictionaryAttackLockReset, PCR_Allocate,
    // ClockSet, FieldUpgradeStart, NV_UndefineSpaceSpecial,
    // NV_GlobalWriteLock, EventSequenceComplete, Duplicate, Import.
    for (std::uint32_t code :
         {0x0126U, 0x0127U, 0x0121U, 0x0129U, 0x0124U, 0x0125U, 0x012EU, 0x0139U, 0x012BU, 0x0128U,
          0x012FU, 0x011FU, 0x0132U, 0x0185U, 0x014BU, 0x0156U}) {
        BOOST_TEST(!ak::hull::tpm_command_allowed(code), code);
        BOOST_TEST(denied(command(code, {rh::platform}, {}, true)).refusal == TpmRefusal::command);
    }
    const auto platform = denied(create_primary(rh::platform));
    BOOST_TEST(platform.refusal == TpmRefusal::hierarchy);
    BOOST_TEST(platform.handle == 1U);
    BOOST_TEST(response_code(ak::hull::tpm_refusal_response(platform)) == 0x185U);
    BOOST_TEST(denied(command(0x0151, {rh::lockout, 0x0300'0000}, {}, true)).handle == 1U);
    BOOST_TEST(denied(command(0x0176, {0x4000'0007, rh::lockout}, Bytes(16))).handle == 2U);
    BOOST_TEST(response_code(ak::hull::tpm_refusal_response(denied(pcr_extend(0)))) == 0x143U);
    BOOST_TEST(denied(command(0x0200)).refusal == TpmRefusal::command);
}

BOOST_AUTO_TEST_CASE(nv_writes_stay_in_the_range,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::array<std::byte, 4> data{};
    BOOST_TEST(check(define_space(0x01C1'0000)).has_value());
    BOOST_TEST(check(define_space(0x01C1'00FF)).has_value());
    BOOST_TEST(denied(define_space(0x01C1'0100)).refusal == TpmRefusal::nv_range);
    BOOST_TEST(denied(define_space(0x01C0'000A)).refusal == TpmRefusal::nv_range);
    BOOST_TEST(denied(define_space(0x8101'0000)).refusal == TpmRefusal::nv_range);
    BOOST_TEST(check(nv_write(0x01C1'0010, data)).has_value());
    const auto ek_write = denied(nv_write(0x01C0'000A, data));
    BOOST_TEST(ek_write.refusal == TpmRefusal::nv_range);
    BOOST_TEST(ek_write.handle == 2U);
    BOOST_TEST(response_code(ak::hull::tpm_refusal_response(ek_write)) == 0x146U);
    BOOST_TEST(denied(command(cc::nv_undefine_space, {rh::owner, 0x0150'0000}, {}, true)).refusal ==
               TpmRefusal::nv_range);
    BOOST_TEST(
        denied(command(cc::nv_undefine_space, {rh::platform, 0x01C1'0000}, {}, true)).refusal ==
        TpmRefusal::hierarchy);
    // NV_ReadLock would lock the EK certificate for the whole host.
    BOOST_TEST(denied(command(0x014F, {0x01C0'000A, 0x01C0'000A}, {}, true)).refusal ==
               TpmRefusal::nv_range);
}

BOOST_AUTO_TEST_CASE(the_ek_certificate_is_readable,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto read = [](std::uint32_t index) {
        return command(cc::nv_read, {index, index}, cat({be16(32), be16(0)}), true);
    };
    BOOST_TEST(check(read(0x01C0'000A)).has_value());  // ECC P-256 EK certificate
    BOOST_TEST(check(read(0x01C0'0002)).has_value());  // RSA 2048
    BOOST_TEST(check(read(0x01C1'0001)).has_value());
    BOOST_TEST(denied(read(0x0150'0000)).refusal == TpmRefusal::nv_range);
    BOOST_TEST(check(command(cc::nv_read_public, {0x01C0'000A})).has_value());
    BOOST_TEST(denied(command(cc::nv_read_public, {0x01C0'8000})).refusal == TpmRefusal::nv_range);
}

BOOST_AUTO_TEST_CASE(startup_and_shutdown_are_answered_here,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto startup = denied(command(cc::startup, {}, be16(0)));
    BOOST_TEST(startup.refusal == TpmRefusal::startup);
    BOOST_TEST(response_code(ak::hull::tpm_refusal_response(startup)) == 0x100U);
    const auto shutdown = denied(command(cc::shutdown, {}, be16(0)));
    BOOST_TEST(shutdown.refusal == TpmRefusal::shutdown);
    BOOST_TEST(response_code(ak::hull::tpm_refusal_response(shutdown)) == 0U);
}

BOOST_AUTO_TEST_CASE(malformed_commands_are_refused,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto c = command(cc::get_random, {}, be16(16));
    BOOST_TEST(denied(Bytes(c.begin(), c.begin() + 9)).refusal == TpmRefusal::malformed);
    c.push_back(std::byte{0});
    BOOST_TEST(denied(c).refusal == TpmRefusal::malformed);  // size field != length
    auto bad_tag = command(cc::get_random, {}, be16(16));
    bad_tag[1] = std::byte{0xC1};  // TPM 1.2's TPM_TAG_RQU_COMMAND
    BOOST_TEST(denied(bad_tag).refusal == TpmRefusal::malformed);
    // Handles cut short.
    BOOST_TEST(denied(command(cc::nv_write, {rh::owner})).refusal == TpmRefusal::malformed);
    // NV_DefineSpace whose public area is cut off.
    auto d = define_space(0x01C1'0000);
    d.resize(d.size() - 12);
    d[5] = static_cast<std::byte>(d.size());  // keep the header's size honest
    BOOST_TEST(denied(d).refusal == TpmRefusal::malformed);
    BOOST_TEST(response_code(ak::hull::tpm_refusal_response({.refusal = TpmRefusal::malformed})) ==
               0x142U);
}

BOOST_AUTO_TEST_SUITE_END()

// --- swtpm's control channel ---------------------------------------------------

namespace {

auto ctrl_request(TpmCtrl c, Bytes payload = {}) -> Bytes {
    auto out = be32(static_cast<std::uint32_t>(c));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

auto send_with_fd(int sock, std::span<const std::byte> bytes, int fd) -> bool {
    iovec iov{.iov_base = const_cast<std::byte*>(bytes.data()), .iov_len = bytes.size()};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
    auto* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(c), &fd, sizeof(int));
    return ::sendmsg(sock, &msg, 0) == static_cast<ssize_t>(bytes.size());
}

auto read_exactly(int fd, std::size_t n) -> std::optional<Bytes> {
    Bytes out(n);
    std::size_t got = 0;
    while (got < n) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&p, 1, 5000) <= 0) {
            return std::nullopt;
        }
        const auto r = ::read(fd, out.data() + got, n - got);
        if (r <= 0) {
            return std::nullopt;
        }
        got += static_cast<std::size_t>(r);
    }
    return out;
}

auto pair() -> std::array<int, 2> {
    std::array<int, 2> fds{-1, -1};
    BOOST_TEST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
    return fds;
}

// Cloud Hypervisor's side of one session, against a session whose
// backend is the test's own end of a socket pair.
struct Vmm {
    std::array<int, 2> ctrl = pair();     // [0] the VMM's end
    std::array<int, 2> data = pair();     // [0] the VMM's end
    std::array<int, 2> backend = pair();  // [0] the "TPM"
    ak::hull::TpmProxyStats stats;
    std::optional<ak::hull::TpmProxySession> session;

    Vmm() { session.emplace(ctrl[1], backend[1], helm_range, stats); }
    Vmm(const Vmm&) = delete;
    auto operator=(const Vmm&) -> Vmm& = delete;
    Vmm(Vmm&&) = delete;
    auto operator=(Vmm&&) -> Vmm& = delete;
    ~Vmm() {
        session.reset();
        for (int fd : {ctrl[0], data[0], data[1], backend[0]}) {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    }

    // Sends a control request and pumps the session; returns `n` reply bytes.
    auto control(const Bytes& request, std::size_t n) -> std::optional<Bytes> {
        if (::write(ctrl[0], request.data(), request.size()) !=
            static_cast<ssize_t>(request.size())) {
            return std::nullopt;
        }
        if (!session->pump()) {
            return std::nullopt;
        }
        return read_exactly(ctrl[0], n);
    }

    auto set_datafd() -> bool {
        const auto req = ctrl_request(TpmCtrl::set_datafd);
        if (!send_with_fd(ctrl[0], req, data[1])) {
            return false;
        }
        ::close(data[1]);  // the session holds its own copy now
        data[1] = -1;
        if (!session->pump()) {
            return false;
        }
        const auto r = read_exactly(ctrl[0], 4);
        return r && *r == be32(0);
    }

    // A TPM command from the guest; pumps once. Its response, if hull
    // answered it alone.
    auto send(const Bytes& c) -> bool {
        return ::write(data[0], c.data(), c.size()) == static_cast<ssize_t>(c.size()) &&
               session->pump();
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(control_channel)

BOOST_AUTO_TEST_CASE(requests_parse_with_their_payloads,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(ak::hull::parse_tpm_ctrl(Bytes{std::byte{0}, std::byte{0}}).error() ==
               TpmCtrlError::incomplete);
    const auto cap = ak::hull::parse_tpm_ctrl(ctrl_request(TpmCtrl::get_capability));
    BOOST_TEST_REQUIRE(cap.has_value());
    BOOST_TEST(cap->size == 4U);
    BOOST_TEST(ak::hull::parse_tpm_ctrl(ctrl_request(TpmCtrl::set_buffersize)).error() ==
               TpmCtrlError::incomplete);
    const auto size = ak::hull::parse_tpm_ctrl(ctrl_request(TpmCtrl::set_buffersize, be32(3968)));
    BOOST_TEST_REQUIRE(size.has_value());
    BOOST_TEST(size->arg == 3968U);
    BOOST_TEST(size->size == 8U);
    const auto loc =
        ak::hull::parse_tpm_ctrl(ctrl_request(TpmCtrl::set_locality, Bytes{std::byte{2}}));
    BOOST_TEST_REQUIRE(loc.has_value());
    BOOST_TEST(loc->arg == 2U);
    BOOST_TEST(loc->size == 5U);
    // State blobs (12, 13), hashing (6-8), store volatile (10), get config
    // (15), get info (18), lock storage (19).
    for (std::uint32_t c : {6U, 7U, 8U, 10U, 12U, 13U, 15U, 18U, 19U, 0U, 0xFFFF'FFFFU}) {
        BOOST_TEST(ak::hull::parse_tpm_ctrl(be32(c)).error() == TpmCtrlError::unknown, c);
    }
}

BOOST_AUTO_TEST_CASE(cloud_hypervisor_starts_the_device,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Vmm vmm;
    // Emulator::new(): the data channel first, then the capabilities.
    BOOST_TEST_REQUIRE(vmm.set_datafd());
    const auto caps = vmm.control(ctrl_request(TpmCtrl::get_capability), 8);
    BOOST_TEST_REQUIRE(caps.has_value());
    Bytes want;
    ak::wire::Writer{want}.be64(ak::hull::tpm_proxy_capabilities);
    BOOST_TEST((*caps == want));
    // Everything Cloud Hypervisor requires; no state blobs.
    constexpr std::uint64_t required = 1U | 2U | 4U | 8U | 128U | 1024U | 4096U | 8192U;
    BOOST_TEST((ak::hull::tpm_proxy_capabilities & required) == required);
    BOOST_TEST((ak::hull::tpm_proxy_capabilities & ((1U << 8U) | (1U << 9U))) == 0U);
    // get_buffer_size(): stop, then set 0 (report); startup_tpm(): stop,
    // set 3968, init.
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::stop), 4) == std::optional{be32(0)}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::set_buffersize, be32(0)), 16) ==
                std::optional{cat({be32(0), be32(4096), be32(1024), be32(4096)})}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::stop), 4) == std::optional{be32(0)}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::set_buffersize, be32(3968)), 16) ==
                std::optional{cat({be32(0), be32(3968), be32(1024), be32(4096)})}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::init, be32(0)), 4) == std::optional{be32(0)}));
    // TPM2_Startup(CLEAR): already started, and the TPM never sees it.
    BOOST_TEST_REQUIRE(vmm.send(command(cc::startup, {}, be16(0))));
    const auto started = read_exactly(vmm.data[0], 10);
    BOOST_TEST_REQUIRE(started.has_value());
    BOOST_TEST(response_code(*started) == 0x100U);
    BOOST_TEST(vmm.stats.absorbed == 1U);
    // The CRB's locality state reads the established bit.
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::get_tpm_established), 8) ==
                std::optional{cat({be32(0), be32(0)})}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::set_locality, Bytes{std::byte{0}}), 4) ==
                std::optional{be32(0)}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::set_locality, Bytes{std::byte{4}}), 4) ==
                std::optional{be32(ak::hull::tpm_ctrl_bad_locality)}));
    BOOST_TEST((vmm.control(ctrl_request(TpmCtrl::cancel_tpm_cmd), 4) == std::optional{be32(0)}));
    BOOST_TEST(vmm.stats.control == 11U);
}

BOOST_AUTO_TEST_CASE(commands_go_through_the_filter,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Vmm vmm;
    BOOST_TEST_REQUIRE(vmm.set_datafd());
    // Allowed: reaches the TPM byte for byte, and its answer comes back.
    const auto random = command(cc::get_random, {}, be16(4));
    BOOST_TEST_REQUIRE(vmm.send(random));
    const auto seen = read_exactly(vmm.backend[0], random.size());
    BOOST_TEST_REQUIRE(seen.has_value());
    BOOST_TEST((*seen == random));
    const auto answer = cat({be16(0x8001), be32(16), be32(0), be16(4), be32(0xA1B2C3D4)});
    // In two pieces, as a stream may deliver it.
    BOOST_TEST(::write(vmm.backend[0], answer.data(), 7) == 7);
    BOOST_TEST(vmm.session->pump());
    BOOST_TEST(::write(vmm.backend[0], answer.data() + 7, answer.size() - 7) ==
               static_cast<ssize_t>(answer.size() - 7));
    BOOST_TEST(vmm.session->pump());
    BOOST_TEST((read_exactly(vmm.data[0], answer.size()) == std::optional{answer}));
    BOOST_TEST(vmm.stats.forwarded == 1U);
    // Refused: answered here; nothing reaches the TPM.
    BOOST_TEST_REQUIRE(vmm.send(pcr_extend(0)));
    const auto refused = read_exactly(vmm.data[0], 10);
    BOOST_TEST_REQUIRE(refused.has_value());
    BOOST_TEST(response_code(*refused) == 0x143U);
    BOOST_TEST(vmm.stats.refused == 1U);
    pollfd p{.fd = vmm.backend[0], .events = POLLIN, .revents = 0};
    BOOST_TEST(::poll(&p, 1, 0) == 0);
    // A size the buffer cannot hold ends the session: the stream is lost.
    const auto huge = cat({be16(0x8001), be32(5000), be32(cc::get_random)});
    BOOST_TEST(::write(vmm.data[0], huge.data(), huge.size()) == static_cast<ssize_t>(huge.size()));
    BOOST_TEST(!vmm.session->pump());
}

// /dev/tpmrm0 opened O_NONBLOCK reads 0, not EAGAIN, while a command is
// still running (harbor run 4: every VM's TPM died after its first
// command). /dev/null reads 0 the same way.
BOOST_AUTO_TEST_CASE(a_tpm_device_still_working_keeps_the_session,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto ctrl = pair();
    auto data = pair();
    const int device = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    BOOST_TEST_REQUIRE(device >= 0);
    ak::hull::TpmProxyStats stats;
    ak::hull::TpmProxySession session{ctrl[1], device, helm_range, stats};
    BOOST_TEST_REQUIRE(send_with_fd(ctrl[0], ctrl_request(TpmCtrl::set_datafd), data[1]));
    ::close(data[1]);
    BOOST_TEST_REQUIRE(session.pump());
    BOOST_TEST_REQUIRE((read_exactly(ctrl[0], 4) == std::optional{be32(0)}));
    const auto random = command(cc::get_random, {}, be16(4));
    BOOST_TEST_REQUIRE(::write(data[0], random.data(), random.size()) ==
                       static_cast<ssize_t>(random.size()));
    BOOST_TEST(session.pump());  // forwarded; the device has no answer yet
    BOOST_TEST(session.pump());
    BOOST_TEST(stats.forwarded == 1U);
    ::close(ctrl[0]);
    ::close(data[0]);
}

BOOST_AUTO_TEST_CASE(anything_else_ends_the_session,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    {
        Vmm vmm;
        const auto get_blob = cat({be32(12), be32(1), be32(1), be32(0)});
        BOOST_TEST(::write(vmm.ctrl[0], get_blob.data(), get_blob.size()) ==
                   static_cast<ssize_t>(get_blob.size()));
        BOOST_TEST(!vmm.session->pump());
    }
    {
        // A data channel that is not a socket is refused.
        Vmm vmm;
        std::array<int, 2> p{};
        BOOST_TEST_REQUIRE(::pipe(p.data()) == 0);
        BOOST_TEST_REQUIRE(send_with_fd(vmm.ctrl[0], ctrl_request(TpmCtrl::set_datafd), p[0]));
        ::close(p[0]);
        ::close(p[1]);
        BOOST_TEST(vmm.session->pump());
        BOOST_TEST((read_exactly(vmm.ctrl[0], 4) == std::optional{be32(ak::hull::tpm_ctrl_fail)}));
        BOOST_TEST(vmm.session->fds()[1] == -1);
    }
    {
        Vmm vmm;
        ::close(vmm.ctrl[0]);
        vmm.ctrl[0] = -1;
        BOOST_TEST(!vmm.session->pump());
    }
}

BOOST_AUTO_TEST_CASE(the_socket_takes_one_vmm_at_a_time,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    TempDir dir;
    const auto path = dir.path() / "tpm";
    int opened = 0;
    auto proxy = ak::hull::TpmProxy::listen(path, helm_range, [&]() -> std::expected<int, int> {
        ++opened;
        return ::open("/dev/null", O_RDWR | O_CLOEXEC);
    });
    BOOST_TEST_REQUIRE(proxy.has_value());
    BOOST_TEST(((fs::status(path).permissions() & fs::perms::all) ==
                (fs::perms::owner_read | fs::perms::owner_write)));
    const auto connect = [&] {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        BOOST_TEST_REQUIRE(fd >= 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
        BOOST_TEST_REQUIRE(::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) ==
                           0);
        return fd;
    };
    const int first = connect();
    (*proxy)->pump();
    BOOST_TEST((*proxy)->connected());
    BOOST_TEST((*proxy)->fds().size() == 3U);  // listener, control, backend
    // The VM rebooted: its VMM reconnects, and the old session goes.
    const int second = connect();
    (*proxy)->pump();
    BOOST_TEST(opened == 2);
    BOOST_TEST((*proxy)->stats().sessions == 2U);
    std::array<std::byte, 1> b{};
    BOOST_TEST(::read(first, b.data(), b.size()) == 0);
    ::close(second);
    (*proxy)->pump();
    BOOST_TEST(!(*proxy)->connected());
    ::close(first);
    proxy->reset();
    BOOST_TEST(!fs::exists(path));
}

// vm.boot is a blocking call, and the VMM builds its TPM device inside it:
// the server answers the VMM's control requests while the caller waits.
BOOST_AUTO_TEST_CASE(a_vmm_is_answered_while_the_caller_blocks,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    TempDir dir;
    const auto path = dir.path() / "tpm";
    auto proxy = ak::hull::TpmProxy::listen(path, helm_range, []() -> std::expected<int, int> {
        return ::open("/dev/null", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    });
    BOOST_TEST_REQUIRE(proxy.has_value());
    std::optional<Bytes> caps;
    {
        const ak::hull::TpmProxyServer serving{proxy->get()};
        // What the caller would block in: a VMM that connects, asks for the
        // capabilities and waits for them.
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        BOOST_TEST_REQUIRE(fd >= 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
        BOOST_TEST_REQUIRE(::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) ==
                           0);
        const auto req = ctrl_request(TpmCtrl::get_capability);
        BOOST_TEST_REQUIRE(::write(fd, req.data(), req.size()) == static_cast<ssize_t>(req.size()));
        caps = read_exactly(fd, 8);
        ::close(fd);
    }
    BOOST_TEST_REQUIRE(caps.has_value());
    Bytes want;
    ak::wire::Writer{want}.be64(ak::hull::tpm_proxy_capabilities);
    BOOST_TEST((*caps == want));
    // A server for no proxy does nothing.
    const ak::hull::TpmProxyServer none{nullptr};
}

BOOST_AUTO_TEST_SUITE_END()

// --- Against swtpm ------------------------------------------------------------------

namespace {

auto find_swtpm() -> std::optional<fs::path> {
    for (const char* p : {"/usr/bin/swtpm", "/usr/local/bin/swtpm"}) {
        if (::access(p, X_OK) == 0) {
            return fs::path{p};
        }
    }
    return std::nullopt;
}

// swtpm with a data socket (the proxy's backend) and a control socket.
struct Swtpm {
    TempDir dir;
    fs::path server;
    pid_t pid;

    explicit Swtpm(const fs::path& binary) : server{dir.path() / "server"}, pid{::fork()} {
        if (pid == 0) {
            const auto ctrl_path = dir.path() / "ctrl";
            const auto server_arg = "type=unixio,path=" + server.native();
            const auto ctrl_arg = "type=unixio,path=" + ctrl_path.native();
            const auto state_arg = "dir=" + dir.path().native();
            ::execl(binary.c_str(), "swtpm", "socket", "--tpm2", "--server", server_arg.c_str(),
                    "--ctrl", ctrl_arg.c_str(), "--tpmstate", state_arg.c_str(), "--flags",
                    "not-need-init,startup-clear", nullptr);
            ::_exit(127);
        }
        for (int i = 0; i < 200 && !fs::exists(server); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
    }
    Swtpm(const Swtpm&) = delete;
    auto operator=(const Swtpm&) -> Swtpm& = delete;
    Swtpm(Swtpm&&) = delete;
    auto operator=(Swtpm&&) -> Swtpm& = delete;
    ~Swtpm() {
        if (pid > 0) {
            ::kill(pid, SIGTERM);
            ::waitpid(pid, nullptr, 0);
        }
    }
};

// A guest's command through a session whose backend is swtpm.
auto transact(ak::hull::TpmProxySession& session, int data, const Bytes& c) -> Bytes {
    BOOST_TEST_REQUIRE(::write(data, c.data(), c.size()) == static_cast<ssize_t>(c.size()));
    Bytes out;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
    while (std::chrono::steady_clock::now() < deadline) {
        std::vector<pollfd> fds;
        for (int fd : session.fds()) {
            if (fd >= 0) {
                fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
            }
        }
        fds.push_back({.fd = data, .events = POLLIN, .revents = 0});
        (void)::poll(fds.data(), fds.size(), 100);
        BOOST_TEST_REQUIRE(session.pump());
        std::array<std::byte, 4096> buf{};
        const auto n = ::recv(data, buf.data(), buf.size(), MSG_DONTWAIT);
        if (n > 0) {
            out.insert(out.end(), buf.begin(), buf.begin() + n);
        }
        if (out.size() >= 10) {
            ak::wire::Reader r{out};
            (void)r.skip(2);
            if (r.be32().value_or(0) == out.size()) {
                return out;
            }
        }
    }
    BOOST_FAIL("no TPM response");
    return out;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(swtpm)

BOOST_AUTO_TEST_CASE(every_class_against_a_real_tpm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto binary = find_swtpm();
    if (!binary) {
        BOOST_TEST_MESSAGE("swtpm is not installed; skipped");
        return;
    }
    Swtpm tpm{*binary};
    // swtpm binds its socket before it listens, so a connect made as soon
    // as the path appears can be refused; try again for a moment.
    auto backend = ak::hull::open_tpm_backend(tpm.server);
    for (int i = 0; i < 200 && !backend && backend.error() == ECONNREFUSED; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
        backend = ak::hull::open_tpm_backend(tpm.server);
    }
    BOOST_TEST_REQUIRE(backend.has_value());
    auto ctrl_fds = pair();
    auto data_fds = pair();
    ak::hull::TpmProxyStats stats;
    ak::hull::TpmProxySession session{ctrl_fds[1], *backend, helm_range, stats};
    BOOST_TEST_REQUIRE(send_with_fd(ctrl_fds[0], ctrl_request(TpmCtrl::set_datafd), data_fds[1]));
    ::close(data_fds[1]);
    BOOST_TEST_REQUIRE(session.pump());
    BOOST_TEST((read_exactly(ctrl_fds[0], 4) == std::optional{be32(0)}));
    const int data = data_fds[0];

    // Startup never reaches it (swtpm already started: it would say
    // TPM_RC_INITIALIZE too).
    BOOST_TEST(response_code(transact(session, data, command(cc::startup, {}, be16(0)))) == 0x100U);
    // Random numbers and PCR reads.
    const auto random = transact(session, data, command(cc::get_random, {}, be16(16)));
    BOOST_TEST(response_code(random) == 0U);
    BOOST_TEST(random.size() == 10U + 2U + 16U);
    BOOST_TEST(response_code(transact(session, data, pcr_read_sha256(11))) == 0U);
    // Keys under helm's own primaries, and under the endorsement hierarchy.
    BOOST_TEST(response_code(transact(session, data, create_primary(rh::owner))) == 0U);
    BOOST_TEST(response_code(transact(session, data, create_primary(rh::endorsement))) == 0U);
    // NV in its range: define, write, undefine.
    const std::array<std::byte, 4> secret{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    BOOST_TEST(response_code(transact(session, data, define_space(0x01C1'0001))) == 0U);
    BOOST_TEST(response_code(transact(session, data, nv_write(0x01C1'0001, secret))) == 0U);
    BOOST_TEST(response_code(transact(
                   session, data,
                   command(cc::nv_undefine_space, {rh::owner, 0x01C1'0001}, {}, true))) == 0U);
    const auto forwarded = stats.forwarded;
    BOOST_TEST(forwarded == 7U);
    // Refused before swtpm: outside the range, the platform hierarchy, PCR
    // extend, clear.
    BOOST_TEST(response_code(transact(session, data, define_space(0x0150'0000))) == 0x146U);
    BOOST_TEST(response_code(transact(session, data, create_primary(rh::platform))) == 0x185U);
    BOOST_TEST(response_code(transact(session, data, pcr_extend(11))) == 0x143U);
    BOOST_TEST(response_code(transact(session, data, command(0x0126, {rh::lockout}, {}, true))) ==
               0x143U);
    BOOST_TEST(stats.forwarded == forwarded);
    BOOST_TEST(stats.refused == 4U);
    // PCR 11 is as it was: the extend never happened.
    const auto before = transact(session, data, pcr_read_sha256(11));
    BOOST_TEST(response_code(before) == 0U);
    BOOST_TEST((before.size() > 32 && std::all_of(before.end() - 32, before.end(),
                                                  [](std::byte b) { return b == std::byte{0}; })));
    ::close(ctrl_fds[0]);
    ::close(data);
}

BOOST_AUTO_TEST_SUITE_END()
