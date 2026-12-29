// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// IscsiTarget (oar/blk/spdk/iscsi_target.hpp) as a guest's initiator
// sees it: an SPDK app serves a volume's AK bdev as an iSCSI target on
// loopback, and a small initiator here (blocking socket, the test thread)
// logs in with CHAP the way EDK2's IScsiDxe and Linux's open-iscsi do,
// then reads and writes. The checks: only the attachment's initiator
// with its secret logs in (wrong secret, wrong name, no CHAP and an
// unknown target are refused with the RFC 7143 status), mutual CHAP
// proves the target, data goes through the AK bdev and comes back, and
// destroy() asks the logged-in guest to log out, takes the target away
// and frees its tag.

#define BOOST_TEST_MODULE iscsi_target_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/iscsi_target.hpp"
#include "oar/blk/volume_engine.hpp"
#include "spdk_test_app.hpp"

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
using Bytes = std::vector<std::uint8_t>;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint64_t blocks = 256;

constexpr std::string_view guest_iqn = "iqn.2026-12.org.bit63.kythira:guest-a";
constexpr std::string_view other_iqn = "iqn.2026-12.org.bit63.kythira:guest-b";
constexpr std::string_view chap_user = "guest-a";
constexpr std::string_view chap_secret = "5d0c7e2b9a41f3868c1e4b70a9d2f615";
constexpr std::string_view mutual_user = "kythira-target";
constexpr std::string_view mutual_secret = "e8a3f1092c4b7d56a0e9c3f2b81d4a77";

auto free_port() -> std::uint16_t {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        BOOST_FAIL("socket() failed");
        return 0;
    }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(a);
    const bool bound = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0 &&
                       ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) == 0;
    ::close(fd);
    BOOST_REQUIRE(bound);
    return ntohs(a.sin_port);
}

class MemoryBackend final : public blk::SyncBlockBackend {
public:
    explicit MemoryBackend(std::size_t bytes) : data(bytes) {}
    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override { return data.size(); }
    [[nodiscard]] auto read(std::uint64_t offset, std::span<std::byte> out)
        -> blk::BackendResult override {
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
        return {};
    }
    [[nodiscard]] auto write(std::uint64_t offset, std::span<const std::byte> in)
        -> blk::BackendResult override {
        std::ranges::copy(in, data.begin() + static_cast<std::ptrdiff_t>(offset));
        return {};
    }
    [[nodiscard]] auto flush() -> blk::BackendResult override { return {}; }

    std::vector<std::byte> data;
};

struct Global {
    std::unique_ptr<ak::test::SpdkApp> app;
    std::unique_ptr<blk::BackendWorker> worker;
    Global() : app{std::make_unique<ak::test::SpdkApp>()}, worker{blk::BackendWorker::create()} {}
    Global(const Global&) = delete;
    auto operator=(const Global&) -> Global& = delete;
    Global(Global&&) = delete;
    auto operator=(Global&&) -> Global& = delete;
    ~Global() {
        app.reset();
        worker.reset();
    }
};

Global* g = nullptr;

struct GlobalFixture {
    Global global;
    GlobalFixture() { g = &global; }
    GlobalFixture(const GlobalFixture&) = delete;
    auto operator=(const GlobalFixture&) -> GlobalFixture& = delete;
    GlobalFixture(GlobalFixture&&) = delete;
    auto operator=(GlobalFixture&&) -> GlobalFixture& = delete;
    ~GlobalFixture() { g = nullptr; }
};

auto app() -> ak::test::SpdkApp& {
    return *g->app;
}

auto volume_id(char last) -> std::string {
    return std::string{"vol-0123456789abcdef"} + last;
}

auto access(bool mutual = false) -> sb::IscsiInitiatorAccess {
    sb::IscsiInitiatorAccess a{.initiator_name = std::string{guest_iqn},
                               .chap_user = std::string{chap_user},
                               .chap_secret = std::string{chap_secret}};
    if (mutual) {
        a.mutual_user = std::string{mutual_user};
        a.mutual_secret = std::string{mutual_secret};
    }
    return a;
}

// One portal on loopback for the whole module, as the card has one.
struct Portal {
    std::uint16_t port{free_port()};
    std::unique_ptr<sb::IscsiPortal> portal;
    Portal() {
        app().run([this] {
            auto p = sb::IscsiPortal::create({.tag = 1, .host = "127.0.0.1", .port = port});
            if (p) {
                portal = std::move(*p);
            }
        });
    }
    Portal(const Portal&) = delete;
    auto operator=(const Portal&) -> Portal& = delete;
    Portal(Portal&&) = delete;
    auto operator=(Portal&&) -> Portal& = delete;
    ~Portal() {
        app().run([this] { portal.reset(); });
    }
};

Portal* portal = nullptr;

auto create_target(sb::IscsiTargetParams p) -> sb::IscsiTarget::Created {
    sb::IscsiTarget::Created out = std::unexpected(sb::IscsiFailure{});
    app().run([&] { out = sb::IscsiTarget::create(std::move(p)); });
    return out;
}

auto destroy_target(std::unique_ptr<sb::IscsiTarget> t) -> void {
    static_cast<void>(app().await<bool>([&t](std::move_only_function<void(bool)> finish) {
        sb::IscsiTarget::destroy(std::move(t), [f = std::move(finish)]() mutable { f(true); });
    }));
}

// A volume's AK bdev (key delivered) and its target.
struct Volume {
    std::string id;
    std::string bdev;
    MemoryBackend* backend{nullptr};
    std::unique_ptr<sb::IscsiTarget> target;

    Volume(char last, int tag, sb::IscsiInitiatorAccess a = access())
        : id{volume_id(last)}, bdev{"ak-" + id} {
        auto mem = std::make_unique<MemoryBackend>(blocks * bs);
        backend = mem.get();
        bool made = false;
        app().run([&] {
            auto r = sb::AkBdev::create(
                {.name = bdev, .volume = {.block_size = bs, .num_blocks = blocks}}, std::move(mem),
                *g->worker);
            if (!r) {
                return;
            }
            std::array<std::byte, blk::xts_key_size> key{};
            for (std::size_t i = 0; i < key.size(); ++i) {
                key[i] = static_cast<std::byte>(i + 3);
            }
            made = (*r)->engine().deliver_key(blk::XtsKey{key}).has_value();
        });
        BOOST_REQUIRE(made);
        auto t = create_target({.volume_id = id,
                                .bdev_name = bdev,
                                .portal_tag = portal->portal->tag(),
                                .tag = tag,
                                .initiator = std::move(a)});
        BOOST_REQUIRE_MESSAGE(t.has_value(), "create: " << (t ? "" : sb::to_string(t.error().kind))
                                                        << " " << (t ? 0 : t.error().rc));
        target = std::move(*t);
    }
    Volume(const Volume&) = delete;
    auto operator=(const Volume&) -> Volume& = delete;
    Volume(Volume&&) = delete;
    auto operator=(Volume&&) -> Volume& = delete;
    ~Volume() {
        if (target) {
            destroy_target(std::move(target));
        }
        static_cast<void>(app().await<int>([this](std::move_only_function<void(int)> finish) {
            sb::AkBdev::destroy(bdev, std::move(finish));
        }));
    }
};

// ---- a minimal initiator (RFC 7143) ----

constexpr std::uint8_t op_login = 0x03;
constexpr std::uint8_t op_scsi = 0x01;
constexpr std::uint8_t op_login_rsp = 0x23;
constexpr std::uint8_t op_scsi_rsp = 0x21;
constexpr std::uint8_t op_data_in = 0x25;
constexpr std::uint8_t op_logout = 0x06;
constexpr std::uint8_t op_logout_rsp = 0x26;
constexpr std::uint8_t op_async = 0x32;
constexpr std::uint8_t immediate = 0x40;

auto put32(std::uint8_t* p, std::uint32_t v) -> void {
    p[0] = static_cast<std::uint8_t>(v >> 24U);
    p[1] = static_cast<std::uint8_t>(v >> 16U);
    p[2] = static_cast<std::uint8_t>(v >> 8U);
    p[3] = static_cast<std::uint8_t>(v);
}

auto get32(const std::uint8_t* p) -> std::uint32_t {
    return (std::uint32_t{p[0]} << 24U) | (std::uint32_t{p[1]} << 16U) |
           (std::uint32_t{p[2]} << 8U) | std::uint32_t{p[3]};
}

auto hex(std::span<const std::uint8_t> b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string s = "0x";
    for (const std::uint8_t c : b) {
        s += digits[c >> 4U];
        s += digits[c & 0xFU];
    }
    return s;
}

auto unhex(std::string_view s) -> Bytes {
    Bytes out;
    if (s.size() < 2 || (s.substr(0, 2) != "0x" && s.substr(0, 2) != "0X")) {
        return out;
    }
    s.remove_prefix(2);
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nib(s[i]) << 4) | nib(s[i + 1])));
    }
    return out;
}

// CHAP_R = MD5(identifier | secret | challenge), RFC 1994.
auto chap_response(std::uint8_t id, std::string_view secret, std::span<const std::uint8_t> chal)
    -> Bytes {
    Bytes in;
    in.push_back(id);
    in.insert(in.end(), secret.begin(), secret.end());
    in.insert(in.end(), chal.begin(), chal.end());
    Bytes md(16);
    unsigned int n = 0;
    BOOST_REQUIRE(EVP_Digest(in.data(), in.size(), md.data(), &n, EVP_md5(), nullptr) == 1);
    return md;
}

using Keys = std::map<std::string, std::string>;

auto encode_keys(const std::vector<std::pair<std::string, std::string>>& kv) -> Bytes {
    Bytes out;
    for (const auto& [k, v] : kv) {
        const std::string s = k + "=" + v;
        out.insert(out.end(), s.begin(), s.end());
        out.push_back(0);
    }
    return out;
}

auto decode_keys(const Bytes& data) -> Keys {
    Keys keys;
    std::string_view rest(reinterpret_cast<const char*>(data.data()), data.size());
    while (!rest.empty()) {
        const auto end = rest.find('\0');
        const auto pair = rest.substr(0, end);
        if (const auto eq = pair.find('='); eq != std::string_view::npos) {
            keys[std::string{pair.substr(0, eq)}] = std::string{pair.substr(eq + 1)};
        }
        if (end == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(end + 1);
    }
    return keys;
}

struct Pdu {
    std::array<std::uint8_t, 48> bhs{};
    Bytes data;
    [[nodiscard]] auto opcode() const -> std::uint8_t { return bhs[0] & 0x3FU; }
};

struct Login {
    bool ok{false};
    std::uint8_t status_class{0xFF};
    std::uint8_t status_detail{0xFF};
    bool target_proven{false};  // mutual CHAP: the target's CHAP_R checked out
};

struct ScsiResult {
    bool done{false};
    std::uint8_t status{0xFF};
    Bytes data;
};

class Initiator {
public:
    // Connects to `host` (an IPv4 or IPv6 address) at `port`.
    explicit Initiator(std::uint16_t port, const std::string& host = "127.0.0.1")
        : _fd{::socket(host.find(':') == std::string::npos ? AF_INET : AF_INET6, SOCK_STREAM, 0)} {
        BOOST_REQUIRE(_fd >= 0);
        timeval tv{.tv_sec = 10, .tv_usec = 0};
        ::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int one = 1;
        ::setsockopt(_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (host.find(':') == std::string::npos) {
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = htons(port);
            BOOST_REQUIRE(::inet_pton(AF_INET, host.c_str(), &a.sin_addr) == 1);
            _connected = ::connect(_fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
        } else {
            sockaddr_in6 a{};
            a.sin6_family = AF_INET6;
            a.sin6_port = htons(port);
            BOOST_REQUIRE(::inet_pton(AF_INET6, host.c_str(), &a.sin6_addr) == 1);
            _connected = ::connect(_fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
        }
    }
    Initiator(const Initiator&) = delete;
    auto operator=(const Initiator&) -> Initiator& = delete;
    Initiator(Initiator&&) = delete;
    auto operator=(Initiator&&) -> Initiator& = delete;
    ~Initiator() { ::close(_fd); }

    [[nodiscard]] auto connected() const -> bool { return _connected; }

    struct Options {
        std::string_view initiator{guest_iqn};
        std::string_view target;
        std::string_view user{chap_user};
        std::string_view secret{chap_secret};
        bool offer_chap{true};
        // Mutual CHAP: the secret the target must prove.
        std::optional<std::string_view> mutual_secret{};
    };

    auto login(const Options& o) -> Login {
        Login r;
        // Security stage, first PDU: who we are, where we go, how we prove it.
        auto rsp = login_pdu(false, 0, 0,
                             {{"InitiatorName", std::string{o.initiator}},
                              {"SessionType", "Normal"},
                              {"TargetName", std::string{o.target}},
                              {"AuthMethod", o.offer_chap ? "CHAP" : "None"}});
        if (!status(rsp, r) || !rsp) {
            return r;
        }
        auto keys = decode_keys(rsp->data);
        if (keys["AuthMethod"] != "CHAP") {
            r.status_class = 0xFE;  // the target took no CHAP: not what we test for
            return r;
        }
        rsp = login_pdu(false, 0, 0, {{"CHAP_A", "5"}});
        if (!status(rsp, r)) {
            return r;
        }
        keys = decode_keys(rsp->data);
        const auto id = static_cast<std::uint8_t>(std::stoi(keys["CHAP_I"]));
        const Bytes challenge = unhex(keys["CHAP_C"]);
        std::vector<std::pair<std::string, std::string>> answer{
            {"CHAP_N", std::string{o.user}},
            {"CHAP_R", hex(chap_response(id, o.secret, challenge))}};
        const std::uint8_t my_id = 0x5A;
        const Bytes my_challenge{0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
                                 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
        if (o.mutual_secret) {
            answer.emplace_back("CHAP_I", std::to_string(my_id));
            answer.emplace_back("CHAP_C", hex(my_challenge));
        }
        // To the operational stage.
        rsp = login_pdu(true, 0, 1, answer);
        if (!status(rsp, r)) {
            return r;
        }
        if (o.mutual_secret) {
            keys = decode_keys(rsp->data);
            // Hex case is the target's to choose: compare the bytes.
            r.target_proven =
                unhex(keys["CHAP_R"]) == chap_response(my_id, *o.mutual_secret, my_challenge);
            if (!r.target_proven) {
                return r;
            }
        }
        // Operational stage to full feature: plain PDUs, immediate data.
        rsp = login_pdu(true, 1, 3,
                        {{"HeaderDigest", "None"},
                         {"DataDigest", "None"},
                         {"ImmediateData", "Yes"},
                         {"InitialR2T", "Yes"},
                         {"MaxRecvDataSegmentLength", "65536"},
                         {"FirstBurstLength", "65536"},
                         {"MaxBurstLength", "262144"}});
        if (!status(rsp, r)) {
            return r;
        }
        r.ok = (rsp->bhs[1] & 0x80U) != 0 && (rsp->bhs[1] & 0x03U) == 3;
        return r;
    }

    // One SCSI command; `out` is sent as immediate data.
    auto scsi(std::span<const std::uint8_t> cdb, std::uint32_t in_len, const Bytes& out = {})
        -> ScsiResult {
        Pdu p;
        p.bhs[0] = op_scsi;
        p.bhs[1] = static_cast<std::uint8_t>(0x80U | (in_len > 0 ? 0x40U : 0U) |
                                             (!out.empty() ? 0x20U : 0U) | 0x01U);
        put32(&p.bhs[16], ++_itt);
        put32(&p.bhs[20], in_len > 0 ? in_len : static_cast<std::uint32_t>(out.size()));
        put32(&p.bhs[24], _cmdsn++);
        put32(&p.bhs[28], _expstatsn);
        std::copy_n(cdb.begin(), std::min<std::size_t>(cdb.size(), 16), &p.bhs[32]);
        p.data = out;
        ScsiResult r;
        if (!send(p)) {
            return r;
        }
        while (auto rsp = recv()) {
            if (rsp->opcode() == op_data_in) {
                const std::uint32_t off = get32(&rsp->bhs[40]);
                if (r.data.size() < off + rsp->data.size()) {
                    r.data.resize(off + rsp->data.size());
                }
                std::ranges::copy(rsp->data, r.data.begin() + off);
                if ((rsp->bhs[1] & 0x01U) != 0) {
                    _expstatsn = get32(&rsp->bhs[24]) + 1;
                    r.status = rsp->bhs[3];
                    r.done = true;
                    return r;
                }
            } else if (rsp->opcode() == op_scsi_rsp) {
                _expstatsn = get32(&rsp->bhs[24]) + 1;
                r.status = rsp->bhs[3];
                r.done = rsp->bhs[2] == 0;
                return r;
            }
        }
        return r;
    }

    // Waits for the target's Asynchronous Message asking for a logout
    // (AsyncEvent 1), logs out as an initiator must, and reads the Logout
    // Response. False if the target asked for nothing or dropped us.
    auto answer_logout_request() -> bool {
        auto m = recv();
        if (!m || m->opcode() != op_async || m->bhs[36] != 1) {
            return false;
        }
        _expstatsn = get32(&m->bhs[24]) + 1;
        Pdu p;
        p.bhs[0] = op_logout | immediate;
        p.bhs[1] = 0x80;  // close the session
        put32(&p.bhs[16], ++_itt);
        put32(&p.bhs[24], _cmdsn);
        put32(&p.bhs[28], _expstatsn);
        if (!send(p)) {
            return false;
        }
        auto r = recv();
        return r && r->opcode() == op_logout_rsp && r->bhs[2] == 0;
    }

private:
    auto send(const Pdu& p) -> bool {
        Bytes buf(p.bhs.begin(), p.bhs.end());
        const auto n = static_cast<std::uint32_t>(p.data.size());
        buf[5] = static_cast<std::uint8_t>(n >> 16U);
        buf[6] = static_cast<std::uint8_t>(n >> 8U);
        buf[7] = static_cast<std::uint8_t>(n);
        buf.insert(buf.end(), p.data.begin(), p.data.end());
        buf.resize((buf.size() + 3) & ~std::size_t{3});
        std::size_t done = 0;
        while (done < buf.size()) {
            const auto w = ::send(_fd, buf.data() + done, buf.size() - done, MSG_NOSIGNAL);
            if (w <= 0) {
                return false;
            }
            done += static_cast<std::size_t>(w);
        }
        return true;
    }

    auto read_exact(std::uint8_t* p, std::size_t n) -> bool {
        std::size_t done = 0;
        while (done < n) {
            const auto r = ::recv(_fd, p + done, n - done, 0);
            if (r <= 0) {
                return false;
            }
            done += static_cast<std::size_t>(r);
        }
        return true;
    }

    auto recv() -> std::optional<Pdu> {
        Pdu p;
        if (!read_exact(p.bhs.data(), p.bhs.size())) {
            return std::nullopt;
        }
        const std::size_t ahs = std::size_t{p.bhs[4]} * 4;
        const std::size_t len =
            (std::size_t{p.bhs[5]} << 16U) | (std::size_t{p.bhs[6]} << 8U) | std::size_t{p.bhs[7]};
        Bytes skip(ahs);
        if (ahs > 0 && !read_exact(skip.data(), ahs)) {
            return std::nullopt;
        }
        Bytes data((len + 3) & ~std::size_t{3});
        if (!data.empty() && !read_exact(data.data(), data.size())) {
            return std::nullopt;
        }
        data.resize(len);
        p.data = std::move(data);
        return p;
    }

    auto login_pdu(bool transit, std::uint8_t csg, std::uint8_t nsg,
                   const std::vector<std::pair<std::string, std::string>>& kv)
        -> std::optional<Pdu> {
        Pdu p;
        p.bhs[0] = op_login | immediate;
        p.bhs[1] = static_cast<std::uint8_t>((transit ? 0x80U : 0U) | (unsigned{csg} << 2U) |
                                             (transit ? unsigned{nsg} : 0U));
        // ISID: random-qualifier format, as open-iscsi uses.
        const std::array<std::uint8_t, 6> isid{0x80, 0x12, 0x34, 0x56, 0x00, 0x01};
        std::ranges::copy(isid, &p.bhs[8]);
        put32(&p.bhs[16], _itt);
        put32(&p.bhs[24], _cmdsn);
        put32(&p.bhs[28], _expstatsn);
        p.data = encode_keys(kv);
        if (!send(p)) {
            return std::nullopt;
        }
        auto rsp = recv();
        if (rsp && rsp->opcode() == op_login_rsp) {
            _expstatsn = get32(&rsp->bhs[24]) + 1;
            _cmdsn = get32(&rsp->bhs[28]);
            return rsp;
        }
        return std::nullopt;
    }

    static auto status(const std::optional<Pdu>& rsp, Login& r) -> bool {
        if (!rsp) {
            r.status_class = 0xFD;  // connection closed or not a login response
            return false;
        }
        r.status_class = rsp->bhs[36];
        r.status_detail = rsp->bhs[37];
        return r.status_class == 0;
    }

    int _fd;
    bool _connected{false};
    std::uint32_t _itt{0};
    std::uint32_t _cmdsn{1};
    std::uint32_t _expstatsn{0};
};

auto rw10(std::uint8_t op, std::uint32_t lba, std::uint16_t count) -> std::array<std::uint8_t, 10> {
    std::array<std::uint8_t, 10> cdb{};
    cdb[0] = op;
    put32(&cdb[2], lba);
    cdb[7] = static_cast<std::uint8_t>(count >> 8U);
    cdb[8] = static_cast<std::uint8_t>(count);
    return cdb;
}

// RFC 7143 11.13.5.
constexpr std::uint8_t initiator_error = 0x02;
constexpr std::uint8_t authentication_failure = 0x01;
constexpr std::uint8_t not_found = 0x03;

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(GlobalFixture);

struct PortalFixture {
    Portal p;
    PortalFixture() { portal = &p; }
    PortalFixture(const PortalFixture&) = delete;
    auto operator=(const PortalFixture&) -> PortalFixture& = delete;
    PortalFixture(PortalFixture&&) = delete;
    auto operator=(PortalFixture&&) -> PortalFixture& = delete;
    ~PortalFixture() { portal = nullptr; }
};

BOOST_AUTO_TEST_CASE(app_and_portal_start) {
    BOOST_TEST_REQUIRE(app().ok());
    PortalFixture f;
    BOOST_TEST_REQUIRE(portal->portal != nullptr);
}

BOOST_AUTO_TEST_CASE(names_and_secrets) {
    BOOST_TEST(sb::volume_iqn("vol-0123456789abcdef0") ==
               "iqn.2026-12.org.bit63.kythira:vol-0123456789abcdef0");
    BOOST_TEST(sb::is_iscsi_name(guest_iqn));
    BOOST_TEST(sb::is_iscsi_name("eui.02004567A425678D"));
    BOOST_TEST(!sb::is_iscsi_name("guest-a"));
    BOOST_TEST(!sb::is_iscsi_name("iqn.2026-12.org.bit63:with space"));
    BOOST_TEST(!sb::is_iscsi_name("iqn." + std::string(220, 'a')));
    BOOST_TEST(sb::is_chap_secret(chap_secret));
    BOOST_TEST(!sb::is_chap_secret("short"));
    BOOST_TEST(!sb::is_chap_secret(std::string(256, 'a')));
}

BOOST_AUTO_TEST_CASE(refusals) {
    BOOST_TEST_REQUIRE(app().ok());
    PortalFixture f;
    BOOST_TEST_REQUIRE(portal->portal != nullptr);
    const auto kind = [](sb::IscsiTargetParams p) {
        auto t = create_target(std::move(p));
        std::string k = t ? "created" : sb::to_string(t.error().kind);
        if (t) {
            destroy_target(std::move(*t));
        }
        return k;
    };
    const auto params = [](sb::IscsiInitiatorAccess a) {
        return sb::IscsiTargetParams{.volume_id = volume_id('1'),
                                     .bdev_name = "x",
                                     .portal_tag = 1,
                                     .tag = 1,
                                     .initiator = std::move(a)};
    };
    auto p = params(access());
    p.volume_id = "vol-1";
    BOOST_TEST(kind(p) == "bad_params");
    p = params(access());
    p.tag = 0;
    BOOST_TEST(kind(p) == "bad_params");
    auto a = access();
    a.initiator_name = "guest";
    BOOST_TEST(kind(params(a)) == "bad_params");
    a = access();
    a.chap_secret = "short";
    BOOST_TEST(kind(params(a)) == "bad_params");
    a = access(true);
    a.mutual_secret = a.chap_secret;  // one secret both ways
    BOOST_TEST(kind(params(a)) == "bad_params");
    a = access(true);
    a.mutual_user.clear();
    BOOST_TEST(kind(params(a)) == "bad_params");
    p = params(access());
    p.portal_tag = 9;
    BOOST_TEST(kind(p) == "no_portal");
    p = params(access());
    p.bdev_name = "no-such-bdev";
    BOOST_TEST(kind(p) == "create_failed");

    // Nothing left behind: the same tag and name come up, then are taken.
    Volume v{'1', 1};
    BOOST_TEST(kind(params(access())) == "exists");
    auto other = params(access());
    other.volume_id = volume_id('2');
    BOOST_TEST(kind(other) == "exists");  // same tag

    sb::IscsiPortal::Created dup = std::unexpected(sb::IscsiFailure{});
    app().run([&dup] {
        dup = sb::IscsiPortal::create({.tag = 1, .host = "127.0.0.1", .port = free_port()});
    });
    BOOST_TEST((!dup && dup.error().kind == sb::IscsiFailure::Kind::exists));
}

BOOST_AUTO_TEST_CASE(the_attachments_initiator_logs_in_and_data_round_trips) {
    BOOST_TEST_REQUIRE(app().ok());
    PortalFixture f;
    BOOST_TEST_REQUIRE(portal->portal != nullptr);
    Volume v{'3', 3};
    Initiator i{portal->port};
    BOOST_TEST_REQUIRE(i.connected());
    const auto l = i.login({.target = v.target->iqn()});
    BOOST_TEST_REQUIRE(l.ok, "login status " << int{l.status_class} << "/" << int{l.status_detail});

    // READ CAPACITY(10): last LBA and block size, as a firmware sizes a disk.
    const std::array<std::uint8_t, 10> cap{0x25};
    const auto c = i.scsi(cap, 8);
    BOOST_TEST_REQUIRE(c.done);
    BOOST_TEST(c.status == 0);
    BOOST_TEST_REQUIRE(c.data.size() == 8U);
    BOOST_TEST(get32(&c.data[0]) == blocks - 1);
    BOOST_TEST(get32(&c.data[4]) == bs);

    Bytes out(bs);
    for (std::size_t n = 0; n < out.size(); ++n) {
        out[n] = static_cast<std::uint8_t>(0x3CU ^ (n & 0xFFU));
    }
    const auto w = i.scsi(rw10(0x2A, 7, 1), 0, out);
    BOOST_TEST(w.done);
    BOOST_TEST(w.status == 0);
    const auto r = i.scsi(rw10(0x28, 7, 1), bs);
    BOOST_TEST_REQUIRE(r.done);
    BOOST_TEST(r.status == 0);
    BOOST_TEST((r.data == out));
    // Through the AK bdev: the backend holds ciphertext, not the data.
    const std::span<const std::byte> stored{v.backend->data.data() + std::size_t{7} * bs, bs};
    BOOST_TEST(!std::ranges::equal(stored, std::as_bytes(std::span{out})));
}

// Task 17 (SPDK patch 0009): one portal group listens on the storage
// target's IPv4 and IPv6 addresses; a second loopback address stands in
// for the IPv6 one, and ::1 too where the machine has IPv6.
BOOST_AUTO_TEST_CASE(one_portal_listens_on_every_address) {
    BOOST_TEST_REQUIRE(app().ok());
    std::vector<std::string> more{"127.0.0.2"};
    bool v6 = false;
    if (const int fd = ::socket(AF_INET6, SOCK_STREAM, 0); fd >= 0) {
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        a.sin6_addr = in6addr_loopback;
        v6 = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
        ::close(fd);
    }
    if (v6) {
        more.emplace_back("[::1]");
    } else {
        BOOST_TEST_MESSAGE("no IPv6 loopback: the ::1 case is skipped");
    }
    const auto port = free_port();
    std::unique_ptr<sb::IscsiPortal> both;
    app().run([&] {
        auto p = sb::IscsiPortal::create(
            {.tag = 2, .host = "127.0.0.1", .port = port, .more_hosts = more});
        if (p) {
            both = std::move(*p);
        }
    });
    BOOST_TEST_REQUIRE(both != nullptr);
    auto t = create_target({.volume_id = volume_id('8'),
                            .bdev_name = "x",
                            .portal_tag = 2,
                            .tag = 8,
                            .initiator = access()});
    // No bdev "x": the target node is refused, but the portals listen.
    BOOST_TEST(!t.has_value());
    for (const std::string& host : {std::string{"127.0.0.1"}, std::string{"127.0.0.2"},
                                    std::string{v6 ? "::1" : "127.0.0.1"}}) {
        Initiator i{port, host};
        BOOST_TEST(i.connected(), "connect to " << host);
    }
    // A bad address leaves nothing behind: tag 3 is free afterwards.
    sb::IscsiPortal::Created bad = std::unexpected(sb::IscsiFailure{});
    app().run([&] {
        bad = sb::IscsiPortal::create(
            {.tag = 3, .host = "127.0.0.1", .port = free_port(), .more_hosts = {""}});
    });
    BOOST_TEST((!bad && bad.error().kind == sb::IscsiFailure::Kind::bad_params));
    app().run([&] { both.reset(); });
}

BOOST_AUTO_TEST_CASE(only_the_attachments_initiator_with_its_secret_logs_in) {
    BOOST_TEST_REQUIRE(app().ok());
    PortalFixture f;
    BOOST_TEST_REQUIRE(portal->portal != nullptr);
    Volume v{'4', 4};
    const std::string iqn = v.target->iqn();
    {
        Initiator i{portal->port};
        const auto l = i.login({.target = iqn, .secret = "not-the-secret-at-all"});
        BOOST_TEST(!l.ok);
        BOOST_TEST(l.status_class == initiator_error);
        BOOST_TEST(l.status_detail == authentication_failure);
    }
    {
        // Another guest that learned the secret still has the wrong name.
        Initiator i{portal->port};
        const auto l = i.login({.initiator = other_iqn, .target = iqn});
        BOOST_TEST(!l.ok);
        BOOST_TEST(l.status_class == initiator_error);
    }
    {
        Initiator i{portal->port};
        const auto l = i.login({.target = iqn, .offer_chap = false});
        BOOST_TEST(!l.ok);
        BOOST_TEST(l.status_class == initiator_error);
    }
    {
        Initiator i{portal->port};
        const auto l = i.login({.target = sb::volume_iqn(volume_id('9'))});
        BOOST_TEST(!l.ok);
        BOOST_TEST(l.status_class == initiator_error);
        BOOST_TEST(l.status_detail == not_found);
    }
    Initiator i{portal->port};
    BOOST_TEST(i.login({.target = iqn}).ok);
}

BOOST_AUTO_TEST_CASE(mutual_chap_proves_the_target) {
    BOOST_TEST_REQUIRE(app().ok());
    PortalFixture f;
    BOOST_TEST_REQUIRE(portal->portal != nullptr);
    Volume v{'5', 5, access(true)};
    {
        // An initiator expecting another secret does not accept this target.
        Initiator i{portal->port};
        const auto l = i.login({.target = v.target->iqn(), .mutual_secret = chap_secret});
        BOOST_TEST(!l.ok);
        BOOST_TEST(!l.target_proven);
    }
    Initiator i{portal->port};
    const auto l = i.login({.target = v.target->iqn(), .mutual_secret = mutual_secret});
    BOOST_TEST(l.target_proven);
    BOOST_TEST(l.ok);
}

BOOST_AUTO_TEST_CASE(destroy_takes_the_target_away_and_frees_its_tag) {
    BOOST_TEST_REQUIRE(app().ok());
    PortalFixture f;
    BOOST_TEST_REQUIRE(portal->portal != nullptr);
    auto v = std::make_unique<Volume>('6', 6);
    const std::string iqn = v->target->iqn();
    Initiator live{portal->port};
    BOOST_TEST_REQUIRE(live.login({.target = iqn}).ok);
    // Detach asks the guest to log out and waits for it (the target drops
    // a guest that does not within 30 s), so start it, then answer.
    std::atomic<bool> destroyed{false};
    app().run([&v, &destroyed] {
        sb::IscsiTarget::destroy(std::move(v->target), [&destroyed] { destroyed = true; });
    });
    BOOST_TEST(live.answer_logout_request());
    for (int i = 0; i < 500 && !destroyed; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    BOOST_TEST_REQUIRE(destroyed.load());
    {
        Initiator late{portal->port};
        const auto l = late.login({.target = iqn});
        BOOST_TEST(!l.ok);
        BOOST_TEST(l.status_detail == not_found);
    }
    // Tag and name free for the volume's next attachment.
    auto again = create_target({.volume_id = v->id,
                                .bdev_name = v->bdev,
                                .portal_tag = portal->portal->tag(),
                                .tag = 6,
                                .initiator = access()});
    BOOST_TEST_REQUIRE(again.has_value());
    v->target = std::move(*again);
}
