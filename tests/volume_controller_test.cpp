// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// VolumeController (oar/blk/spdk/volume_controller.hpp) as a guest would
// see it, with no VMM: the controller listens on NVMe/TCP loopback in
// place of vfio-user (the subsystem is the same whatever the transport),
// and SPDK's NVMe host driver, in the same app, connects to it. Every
// host step is asynchronous and driven by a poller, since the target and
// the host share the app's one reactor. The checks: Identify carries the
// volume ID as serial and the fixed model; data goes through the AK bdev
// and comes back; a read-only attachment reports the namespace write
// protected and fails writes with Namespace Is Write Protected while
// reads still work; refusals and teardown.

#define BOOST_TEST_MODULE volume_controller_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/attach_keys.hpp"
#include "oar/blk/spdk/storage_transport.hpp"
#include "oar/blk/spdk/storage_vm_endpoints.hpp"
#include "oar/blk/spdk/volume_controller.hpp"
#include "oar/blk/volume_engine.hpp"
#include "proto/storage_vm_layout.hpp"
#include "spdk_test_app.hpp"
#include "vfio_user_client.hpp"

extern "C" {
#include <spdk/env.h>
#include <spdk/keyring.h>
#include <spdk/nvme.h>
#include <spdk/nvme_spec.h>
#include <spdk/nvmf.h>
#include <spdk/thread.h>
}

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
using Kind = sb::ControllerFailure::Kind;
using Bytes = std::vector<std::byte>;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint64_t blocks = 256;

auto free_port() -> int {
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

// Per-attachment credentials as helm would draw them (DHHC-1, 32-byte
// keys with their CRC-32).
constexpr std::string_view guest_nqn =
    "nqn.2014-08.org.nvmexpress:uuid:7d1c5a3e-0b6f-4c2e-9a51-3f0e8d2a6b11";
constexpr std::string_view other_nqn =
    "nqn.2014-08.org.nvmexpress:uuid:7d1c5a3e-0b6f-4c2e-9a51-3f0e8d2a6b22";
constexpr std::string_view secret_a = "DHHC-1:00:BRAbJjE8R1JdaHN+iZSfqrXAy9bh7PcCDRgjLjlET1qdgx2T:";
constexpr std::string_view secret_b = "DHHC-1:00:KjVAS1ZhbHeCjZijrrnEz9rl8PsGERwnMj1IU15pdH/AYcys:";
constexpr std::string_view secret_c = "DHHC-1:00:T1plcHuGkZynsr3I097p9P8KFSArNkFMV2JteIOOmaRZEos7:";

auto guest_access() -> sb::HostAccess {
    return {.host_nqn = std::string{guest_nqn}, .secret = std::string{secret_a}};
}

auto listen_on(int port, std::string_view address = "127.0.0.1") -> std::string {
    const bool v6 = address.find(':') != std::string_view::npos;
    return std::format("trtype:TCP adrfam:{} traddr:{} trsvcid:{}", v6 ? "IPv6" : "IPv4", address,
                       port);
}

// True if this machine can listen on ::1 (some CI sandboxes have no IPv6).
auto have_ipv6_loopback() -> bool {
    const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_loopback;
    const bool ok = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
    ::close(fd);
    return ok;
}

constexpr std::string_view config = R"({"subsystems": [
  {"subsystem": "nvmf", "config": [
    {"method": "nvmf_create_transport",
     "params": {"trtype": "TCP", "max_queue_depth": 32, "num_shared_buffers": 64}}
  ]}
]})";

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
        ++writes;
        std::ranges::copy(in, data.begin() + static_cast<std::ptrdiff_t>(offset));
        return {};
    }
    [[nodiscard]] auto flush() -> blk::BackendResult override { return {}; }

    Bytes data;
    std::atomic<int> writes{0};
};

struct Global {
    std::unique_ptr<ak::test::SpdkApp> app;
    std::unique_ptr<blk::BackendWorker> worker;
    Global()
        : app{std::make_unique<ak::test::SpdkApp>(std::string{config})},
          worker{blk::BackendWorker::create()} {}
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

// Runs `step` from a poller on the app thread until it returns true.
// No Boost checks inside: the app thread cannot take an exception.
auto poll_until(std::move_only_function<bool()> step) -> void {
    struct Ctx {
        std::move_only_function<bool()> step;
        std::move_only_function<void(bool)> finish;
        spdk_poller* poller{nullptr};
    };
    static_cast<void>(app().await<bool>([&step](std::move_only_function<void(bool)> finish) {
        auto* ctx = new Ctx{.step = std::move(step), .finish = std::move(finish)};
        ctx->poller = spdk_poller_register(
            [](void* arg) -> int {
                auto* c = static_cast<Ctx*>(arg);
                if (!c->step()) {
                    return SPDK_POLLER_IDLE;
                }
                spdk_poller_unregister(&c->poller);
                auto f = std::move(c->finish);
                delete c;
                f(true);
                return SPDK_POLLER_BUSY;
            },
            ctx, 0);
    }));
}

auto volume_id(char last) -> std::string {
    return std::string{"vol-0123456789abcdef"} + last;
}

// One volume: an AK bdev over memory (key delivered), and its controller.
struct Volume {
    std::string id;
    std::string bdev;
    MemoryBackend* backend{nullptr};
    std::unique_ptr<sb::VolumeController> controller;
    int port{0};

    Volume(char last, bool read_only, std::optional<sb::HostAccess> host = guest_access(),
           std::string_view also_on = {})
        : id{volume_id(last)}, bdev{"ak-" + id}, port{free_port()} {
        auto mem = std::make_unique<MemoryBackend>(blocks * bs);
        backend = mem.get();
        for (std::size_t i = 0; i < mem->data.size(); ++i) {
            mem->data[i] = static_cast<std::byte>(i % 251U);
        }
        bool made = false;
        app().run([&] {
            auto r = sb::AkBdev::create({.name = bdev,
                                         .volume = {.block_size = bs, .num_blocks = blocks},
                                         .read_only = read_only},
                                        std::move(mem), *g->worker);
            if (!r) {
                return;
            }
            std::array<std::byte, blk::xts_key_size> key{};
            for (std::size_t i = 0; i < key.size(); ++i) {
                key[i] = static_cast<std::byte>(i + 1);
            }
            made = (*r)->engine().deliver_key(blk::XtsKey{key}).has_value();
        });
        BOOST_REQUIRE(made);
        auto c = create({.volume_id = id,
                         .bdev_name = bdev,
                         .listen = listen_on(port),
                         .also_listen = also_on.empty() ? std::string{} : listen_on(port, also_on),
                         .host = std::move(host)});
        BOOST_REQUIRE_MESSAGE(c.has_value(),
                              "create: " << (c ? "" : sb::to_string(c.error().kind)));
        controller = std::move(*c);
    }
    Volume(const Volume&) = delete;
    auto operator=(const Volume&) -> Volume& = delete;
    Volume(Volume&&) = delete;
    auto operator=(Volume&&) -> Volume& = delete;
    ~Volume() {
        if (controller) {
            destroy();
        }
        static_cast<void>(app().await<int>([this](std::move_only_function<void(int)> finish) {
            sb::AkBdev::destroy(bdev, std::move(finish));
        }));
    }

    static auto create(const sb::ControllerParams& p) -> sb::VolumeController::Created {
        return app().await<sb::VolumeController::Created>(
            [&p](std::move_only_function<void(sb::VolumeController::Created)> finish) {
                sb::VolumeController::create(p, std::move(finish));
            });
    }

    auto destroy() -> void {
        static_cast<void>(app().await<bool>([this](std::move_only_function<void(bool)> finish) {
            sb::VolumeController::destroy(std::move(controller),
                                          [f = std::move(finish)]() mutable { f(true); });
        }));
    }
};

// What a guest's driver learns, and the outcome of its I/O.
struct Host {
    spdk_nvme_ctrlr* ctrlr{nullptr};
    spdk_nvme_qpair* qpair{nullptr};
    spdk_nvme_ns* ns{nullptr};

    static inline spdk_nvme_ctrlr* attached = nullptr;

    // What the guest's initiator presents: its NQN, the secret it proves
    // and, for bidirectional authentication, the one it expects back.
    struct Credentials {
        std::string_view host_nqn{guest_nqn};
        std::string_view secret{secret_a};
        std::string_view ctrlr_secret{};
        std::string_view address{"127.0.0.1"};  // the listener's
    };
    std::optional<sb::AttachKey> key;
    std::optional<sb::AttachKey> ctrlr_key;

    // Connects to `port` as the attachment's guest; false if it could not.
    auto connect(int port, std::string_view nqn) -> bool {
        return connect(port, nqn, Credentials{});
    }

    // Connects to `port` with `creds`; false if it could not.
    auto connect(int port, std::string_view nqn, const Credentials& creds) -> bool {
        spdk_nvme_transport_id trid{};
        const std::string s = listen_on(port, creds.address) + " subnqn:" + std::string{nqn};
        if (spdk_nvme_transport_id_parse(&trid, s.c_str()) != 0) {
            return false;
        }
        spdk_nvme_probe_ctx* probe = nullptr;
        bool failed = false;
        attached = nullptr;
        app().run([&] {
            key.reset();
            ctrlr_key.reset();
            if (!creds.secret.empty()) {
                if (auto k = sb::AttachKey::add("test-initiator", creds.secret)) {
                    key = std::move(*k);
                }
            }
            if (!creds.ctrlr_secret.empty()) {
                if (auto k = sb::AttachKey::add("test-initiator-ctrlr", creds.ctrlr_secret)) {
                    ctrlr_key = std::move(*k);
                }
            }
            spdk_nvme_ctrlr_opts opts{};
            spdk_nvme_ctrlr_get_default_ctrlr_opts(&opts, sizeof(opts));
            const auto n = std::min(creds.host_nqn.size(), sizeof(opts.hostnqn) - 1);
            std::memcpy(opts.hostnqn, creds.host_nqn.data(), n);
            opts.hostnqn[n] = '\0';
            opts.dhchap_key = key ? key->key() : nullptr;
            opts.dhchap_ctrlr_key = ctrlr_key ? ctrlr_key->key() : nullptr;
            probe = spdk_nvme_connect_async(
                &trid, &opts,
                [](void* /*ctx*/, const spdk_nvme_transport_id* /*t*/, spdk_nvme_ctrlr* c,
                   const spdk_nvme_ctrlr_opts* /*o*/) { attached = c; });
            failed = probe == nullptr;
        });
        if (failed) {
            return false;
        }
        poll_until([probe] { return spdk_nvme_probe_poll_async(probe) != -EAGAIN; });
        ctrlr = attached;
        if (ctrlr == nullptr) {
            return false;
        }
        app().run([this] {
            ns = spdk_nvme_ctrlr_get_ns(ctrlr, 1);
            spdk_nvme_io_qpair_opts q{};
            spdk_nvme_ctrlr_get_default_io_qpair_opts(ctrlr, &q, sizeof(q));
            q.async_mode = true;
            qpair = spdk_nvme_ctrlr_alloc_io_qpair(ctrlr, &q, sizeof(q));
        });
        if (qpair == nullptr || ns == nullptr) {
            return false;
        }
        bool ok = false;
        poll_until([this, &ok] {
            if (spdk_nvme_qpair_is_connected(qpair)) {
                ok = true;
                return true;
            }
            return spdk_nvme_qpair_process_completions(qpair, 0) < 0;
        });
        return ok;
    }

    auto disconnect() -> void {
        if (ctrlr == nullptr) {
            return;
        }
        spdk_nvme_detach_ctx* detach = nullptr;
        app().run([this, &detach] {
            if (qpair != nullptr) {
                static_cast<void>(spdk_nvme_ctrlr_free_io_qpair(qpair));
            }
            static_cast<void>(spdk_nvme_detach_async(ctrlr, &detach));
        });
        if (detach != nullptr) {
            poll_until([detach] { return spdk_nvme_detach_poll_async(detach) != -EAGAIN; });
        }
        ctrlr = nullptr;
        qpair = nullptr;
        app().run([this] {
            key.reset();
            ctrlr_key.reset();
        });
    }

    Host() = default;
    Host(const Host&) = delete;
    auto operator=(const Host&) -> Host& = delete;
    Host(Host&&) = delete;
    auto operator=(Host&&) -> Host& = delete;
    ~Host() { disconnect(); }

    struct Status {
        bool done{false};
        std::uint16_t sct{0};
        std::uint16_t sc{0};
        [[nodiscard]] auto ok() const -> bool { return done && sct == 0 && sc == 0; }
    };

    // One read or write of `count` blocks at `lba` through `buf`.
    auto io(bool write, std::uint64_t lba, std::uint32_t count, void* buf) -> Status {
        Status st;
        int rc = 0;
        app().run([&] {
            const auto cb = [](void* arg, const spdk_nvme_cpl* cpl) {
                auto* s = static_cast<Status*>(arg);
                s->sct = cpl->status.sct;
                s->sc = cpl->status.sc;
                s->done = true;
            };
            rc = write ? spdk_nvme_ns_cmd_write(ns, qpair, buf, lba, count, cb, &st, 0)
                       : spdk_nvme_ns_cmd_read(ns, qpair, buf, lba, count, cb, &st, 0);
        });
        if (rc != 0) {
            return st;
        }
        poll_until(
            [this, &st] { return st.done || spdk_nvme_qpair_process_completions(qpair, 0) < 0; });
        return st;
    }
};

struct DmaBuffer {
    void* p;
    std::size_t size;
    explicit DmaBuffer(std::size_t n) : p{spdk_dma_zmalloc(n, 4096, nullptr)}, size{n} {
        BOOST_REQUIRE(p != nullptr);
    }
    DmaBuffer(const DmaBuffer&) = delete;
    auto operator=(const DmaBuffer&) -> DmaBuffer& = delete;
    DmaBuffer(DmaBuffer&&) = delete;
    auto operator=(DmaBuffer&&) -> DmaBuffer& = delete;
    ~DmaBuffer() { spdk_dma_free(p); }
    [[nodiscard]] auto bytes() const -> std::span<std::byte> {
        return {static_cast<std::byte*>(p), size};
    }
};

auto field(const void* p, std::size_t n) -> std::string {
    std::string s(static_cast<const char*>(p), n);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) {
        s.pop_back();
    }
    return s;
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(GlobalFixture);

BOOST_AUTO_TEST_CASE(app_starts) {
    BOOST_TEST_REQUIRE(app().ok());
}

BOOST_AUTO_TEST_CASE(volume_ids_and_nqns) {
    BOOST_TEST(sb::is_volume_id("vol-0123456789abcdef0"));
    BOOST_TEST(!sb::is_volume_id("vol-0123456789abcdef"));    // 16 digits
    BOOST_TEST(!sb::is_volume_id("vol-0123456789abcdef01"));  // 18
    BOOST_TEST(!sb::is_volume_id("vol-0123456789ABCDEF0"));   // upper case
    BOOST_TEST(!sb::is_volume_id("vox-0123456789abcdef0"));
    BOOST_TEST(sb::volume_nqn("vol-0123456789abcdef0") ==
               "nqn.2026-12.org.bit63.kythira:vol-0123456789abcdef0");
    BOOST_TEST(sb::volume_serial("vol-0123456789abcdef0") == "vol0123456789abcdef0");
}

BOOST_AUTO_TEST_CASE(identify_names_the_volume_and_data_round_trips) {
    BOOST_TEST_REQUIRE(app().ok());
    Volume v{'1', false};
    Host h;
    BOOST_TEST_REQUIRE(h.connect(v.port, v.controller->nqn()));

    const spdk_nvme_ctrlr_data* cd = spdk_nvme_ctrlr_get_data(h.ctrlr);
    BOOST_TEST(field(cd->sn, sizeof(cd->sn)) == "vol0123456789abcdef1");
    BOOST_TEST(field(cd->mn, sizeof(cd->mn)) == std::string{sb::volume_model});
    // The oar-blk release, not SPDK's version (SPDK patch 0005).
    BOOST_TEST(field(cd->fr, sizeof(cd->fr)) == std::string{sb::firmware_revision()});
    BOOST_TEST(sb::firmware_revision() == "0.1.0");
    const spdk_nvme_ns_data* nd = spdk_nvme_ns_get_data(h.ns);
    BOOST_TEST(nd->nsze == blocks);
    BOOST_TEST(spdk_nvme_ns_get_sector_size(h.ns) == bs);
    BOOST_TEST(nd->nsattr.cwp == 0U);

    DmaBuffer out{2 * bs};
    for (std::size_t i = 0; i < out.size; ++i) {
        out.bytes()[i] = static_cast<std::byte>(0xA5U ^ (i & 0xFFU));
    }
    BOOST_TEST(h.io(true, 10, 2, out.p).ok());
    BOOST_TEST(v.backend->writes.load() > 0);
    DmaBuffer in{2 * bs};
    BOOST_TEST(h.io(false, 10, 2, in.p).ok());
    BOOST_TEST(std::memcmp(in.p, out.p, out.size) == 0);
}

BOOST_AUTO_TEST_CASE(read_only_volume_is_write_protected) {
    BOOST_TEST_REQUIRE(app().ok());
    Volume v{'2', true};
    Host h;
    BOOST_TEST_REQUIRE(h.connect(v.port, v.controller->nqn()));

    const spdk_nvme_ns_data* nd = spdk_nvme_ns_get_data(h.ns);
    BOOST_TEST(nd->nsattr.cwp == 1U);

    DmaBuffer buf{bs};
    const auto w = h.io(true, 0, 1, buf.p);
    BOOST_TEST(w.done);
    BOOST_TEST(w.sct == SPDK_NVME_SCT_GENERIC);
    BOOST_TEST(w.sc == SPDK_NVME_SC_COMMAND_NAMESPACE_IS_PROTECTED);
    BOOST_TEST(v.backend->writes.load() == 0);
    BOOST_TEST(h.io(false, 0, 1, buf.p).ok());
}

BOOST_AUTO_TEST_CASE(refusals) {
    BOOST_TEST_REQUIRE(app().ok());
    const auto kind = [](const sb::VolumeController::Created& c) {
        return std::string{c ? "created" : sb::to_string(c.error().kind)};
    };
    BOOST_TEST(
        kind(Volume::create({.volume_id = "vol-1", .bdev_name = "x", .listen = listen_on(1)})) ==
        "bad_volume_id");
    BOOST_TEST(kind(Volume::create({.volume_id = volume_id('3'),
                                    .bdev_name = "x",
                                    .listen = "no transport here"})) == "bad_listen");
    BOOST_TEST(kind(Volume::create({.volume_id = volume_id('3'),
                                    .bdev_name = "no-such-bdev",
                                    .listen = listen_on(free_port()),
                                    .host = guest_access()})) == "namespace_failed");
    // The failed create left nothing behind, keys included: the same
    // volume comes up.
    Volume v{'3', false};
    BOOST_TEST(kind(Volume::create({.volume_id = v.id,
                                    .bdev_name = v.bdev,
                                    .listen = listen_on(free_port()),
                                    .host = guest_access()})) == "exists");
}

BOOST_AUTO_TEST_CASE(a_network_listener_needs_one_host_and_its_secret) {
    BOOST_TEST_REQUIRE(app().ok());
    const auto kind = [](const sb::ControllerParams& p) {
        auto c = Volume::create(p);
        return std::string{c ? "created" : sb::to_string(c.error().kind)};
    };
    const auto params = [](sb::HostAccess h) {
        return sb::ControllerParams{.volume_id = volume_id('5'),
                                    .bdev_name = "x",
                                    .listen = listen_on(free_port()),
                                    .host = std::move(h)};
    };
    // Anything on the network reaches a TCP listener, so it needs a host.
    BOOST_TEST(kind({.volume_id = volume_id('5'), .bdev_name = "x", .listen = listen_on(1)}) ==
               "bad_host");
    BOOST_TEST(kind(params({.host_nqn = "", .secret = std::string{secret_a}})) == "bad_host");
    BOOST_TEST(kind(params({.host_nqn = "host-a", .secret = std::string{secret_a}})) == "bad_host");
    BOOST_TEST(kind(params({.host_nqn = std::string{guest_nqn}, .secret = "hunter2"})) ==
               "bad_host");
    BOOST_TEST(kind(params({.host_nqn = std::string{guest_nqn},
                            .secret = std::string{secret_a},
                            .ctrlr_secret = std::string{secret_a}})) == "bad_host");
}

BOOST_AUTO_TEST_CASE(only_the_attachments_host_with_its_secret_connects) {
    BOOST_TEST_REQUIRE(app().ok());
    Volume v{'6', false};
    {
        Host wrong_secret;
        BOOST_TEST(!wrong_secret.connect(v.port, v.controller->nqn(), {.secret = secret_b}));
    }
    {
        Host no_secret;
        BOOST_TEST(!no_secret.connect(v.port, v.controller->nqn(), {.secret = ""}));
    }
    {
        // Another guest that learned this attachment's secret still has
        // the wrong NQN.
        Host other;
        BOOST_TEST(!other.connect(v.port, v.controller->nqn(), {.host_nqn = other_nqn}));
    }
    Host h;
    BOOST_TEST_REQUIRE(h.connect(v.port, v.controller->nqn()));
    DmaBuffer buf{bs};
    BOOST_TEST(h.io(false, 0, 1, buf.p).ok());
}

// Task 17: the storage target answers on its IPv6 address too, with the
// same host and secret; here a second loopback address stands in for it,
// and ::1 where the machine has IPv6.
BOOST_AUTO_TEST_CASE(a_second_listener_takes_the_same_host) {
    BOOST_TEST_REQUIRE(app().ok());
    const auto kind = [](const sb::ControllerParams& p) {
        auto c = Volume::create(p);
        return std::string{c ? "created" : sb::to_string(c.error().kind)};
    };
    BOOST_TEST(kind({.volume_id = volume_id('9'),
                     .bdev_name = "x",
                     .listen = listen_on(free_port()),
                     .also_listen = "trtype:VFIOUSER traddr:/tmp/x",
                     .host = guest_access()}) == "bad_listen");
    for (const std::string_view second : {std::string_view{"127.0.0.2"}, std::string_view{"::1"}}) {
        if (second == "::1" && !have_ipv6_loopback()) {
            BOOST_TEST_MESSAGE("no IPv6 loopback: the ::1 case is skipped");
            continue;
        }
        Volume v{'a', false, guest_access(), second};
        {
            Host first;
            BOOST_TEST_REQUIRE(first.connect(v.port, v.controller->nqn()));
        }
        {
            Host wrong;
            BOOST_TEST(!wrong.connect(v.port, v.controller->nqn(),
                                      {.secret = secret_b, .address = second}));
        }
        Host h;
        BOOST_TEST_REQUIRE(h.connect(v.port, v.controller->nqn(), {.address = second}));
        DmaBuffer buf{bs};
        BOOST_TEST(h.io(false, 0, 1, buf.p).ok());
    }
}

BOOST_AUTO_TEST_CASE(bidirectional_authentication_checks_the_controller_too) {
    BOOST_TEST_REQUIRE(app().ok());
    auto access = guest_access();
    access.ctrlr_secret = std::string{secret_c};
    Volume v{'7', false, access};
    {
        // A target that cannot prove the controller secret is refused by
        // the initiator.
        Host h;
        BOOST_TEST(!h.connect(v.port, v.controller->nqn(), {.ctrlr_secret = secret_b}));
    }
    Host h;
    BOOST_TEST_REQUIRE(h.connect(v.port, v.controller->nqn(), {.ctrlr_secret = secret_c}));
}

BOOST_AUTO_TEST_CASE(attachment_keys_stay_in_memory_and_go_with_their_owner) {
    BOOST_TEST_REQUIRE(app().ok());
    BOOST_TEST(sb::is_dhchap_secret(secret_a));
    BOOST_TEST(!sb::is_dhchap_secret("DHHC-1:00:"));
    BOOST_TEST(!sb::is_dhchap_secret("DHHC-1:0g:BRAbJjE8R1JdaHN+:"));
    BOOST_TEST(!sb::is_dhchap_secret("DHHC-1:00:BRAb JjE8:"));
    BOOST_TEST(!sb::is_dhchap_secret("DHHC-1:00:BRAbJjE8"));  // no closing colon
    BOOST_TEST(!sb::is_dhchap_secret(std::string(300, 'A')));
    // No Boost checks on the app thread: results come back to check here.
    struct Seen {
        bool added{false};
        std::string material;
        int duplicate{0};
        int colon{0};
        int plain{0};
        bool held_while_owned{false};
        bool gone_after{false};
        bool name_reusable{false};
    } seen;
    app().run([&seen] {
        auto a = sb::AttachKey::add("k-one", secret_a);
        seen.added = a.has_value();
        if (!a) {
            return;
        }
        std::array<char, 256> buf{};
        const int n = spdk_key_get_key(a->key(), buf.data(), static_cast<int>(buf.size()));
        seen.material.assign(buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0);
        seen.duplicate = sb::AttachKey::add("k-one", secret_b).error();
        seen.colon = sb::AttachKey::add("ns:k-two", secret_b).error();
        seen.plain = sb::AttachKey::add("k-two", "plain").error();
        {
            const sb::AttachKey moved = std::move(*a);
            spdk_key* k = spdk_keyring_get_key("k-one");
            seen.held_while_owned = k != nullptr;
            spdk_keyring_put_key(k);
        }
        seen.gone_after = spdk_keyring_get_key("k-one") == nullptr;
        seen.name_reusable = sb::AttachKey::add("k-one", secret_b).has_value();
    });
    BOOST_TEST_REQUIRE(seen.added);
    BOOST_TEST(seen.material == secret_a);
    BOOST_TEST(seen.duplicate == -EEXIST);
    BOOST_TEST(seen.colon == -EINVAL);
    BOOST_TEST(seen.plain == -EINVAL);
    BOOST_TEST(seen.held_while_owned);
    // Gone with its owner: the name is free again.
    BOOST_TEST(seen.gone_after);
    BOOST_TEST(seen.name_reusable);
}

BOOST_AUTO_TEST_CASE(destroy_takes_the_device_away) {
    BOOST_TEST_REQUIRE(app().ok());
    Volume v{'4', false};
    {
        Host h;
        BOOST_TEST_REQUIRE(h.connect(v.port, v.controller->nqn()));
    }
    v.destroy();
    Host late;
    BOOST_TEST(!late.connect(v.port, sb::volume_nqn(v.id)));
    // The NQN and the volume's key names are free again.
    auto again = Volume::create({.volume_id = v.id,
                                 .bdev_name = v.bdev,
                                 .listen = listen_on(v.port),
                                 .host = guest_access()});
    BOOST_TEST_REQUIRE(again.has_value());
    v.controller = std::move(*again);
}

// The storage VM's transport (Requirement 2.4): queue_cap I/O queues
// plus the admin queue, BAR0 mappable, so SPDK keeps shadow doorbells
// off; a controller listens on it at a directory.
BOOST_AUTO_TEST_CASE(vfio_user_transport_caps_queues) {
    BOOST_TEST_REQUIRE(app().ok());
    const auto add = [](std::uint16_t cap) {
        auto r = app().await<sb::TransportAdded>(
            [cap](std::move_only_function<void(sb::TransportAdded)> finish) {
                sb::add_vfio_user_transport(cap, std::move(finish));
            });
        return std::string{r ? "added" : sb::to_string(r.error().kind)};
    };
    BOOST_TEST(add(0) == "bad_queue_cap");
    BOOST_TEST(add(sb::max_queue_cap + 1) == "bad_queue_cap");
    BOOST_TEST_REQUIRE(add(sb::default_queue_cap) == "added");
    BOOST_TEST(add(sb::default_queue_cap) == "exists");
    std::uint16_t qpairs = 0;
    app().run([&] {
        auto* t = spdk_nvmf_tgt_get_transport(spdk_nvmf_get_tgt(nullptr), "VFIOUSER");
        if (t != nullptr) {
            qpairs = spdk_nvmf_get_transport_opts(t)->max_qpairs_per_ctrlr;
        }
    });
    BOOST_TEST(qpairs == sb::default_queue_cap + 1);

    // A volume's controller on it: SPDK makes the socket in the directory.
    Volume v{'5', false};
    v.destroy();
    const auto dir =
        std::filesystem::temp_directory_path() / ("ak-vfu-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    auto c = Volume::create({.volume_id = v.id,
                             .bdev_name = v.bdev,
                             .listen = "trtype:VFIOUSER traddr:" + dir.native()});
    BOOST_TEST_REQUIRE(c.has_value());
    v.controller = std::move(*c);
    BOOST_TEST(std::filesystem::exists(dir / "cntrl"));
    v.destroy();
    std::filesystem::remove_all(dir);
}

// The storage VM's controllers (task 9): the listener's BAR0 memory is
// the function's doorbell page, and a client attaching gets exactly the
// windows the page's record names. Over a unix socket here, as sandboxes
// have no vsock loopback; the vsock port is the only difference.
BOOST_AUTO_TEST_CASE(storage_vm_controllers_map_only_their_windows) {
    BOOST_TEST_REQUIRE(app().ok());
    const auto root =
        std::filesystem::temp_directory_path() / ("ak-sv-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    const auto file = [](const std::filesystem::path& p, std::size_t size) {
        std::filesystem::create_directories(p.parent_path());
        std::ofstream{p}.close();
        std::filesystem::resize_file(p, size);
    };
    auto e = sb::StorageVmEndpoints::create({.pci_root = root / "pci",
                                             .notify_fd = -1,
                                             .vsock = false,
                                             .socket_dir = root / "sock",
                                             .log = {}});
    BOOST_TEST_REQUIRE(e != nullptr);
    BOOST_TEST(sb::StorageVmEndpoints::create({}) == nullptr);  // one at a time
    BOOST_TEST(e->doorbell_path(1) == root / "pci" / "0003:00:02.0" / "resource2");
    BOOST_TEST(e->window_path(32) == root / "pci" / "0002:00:01.0" / "resource2");
    constexpr std::size_t window_size = std::size_t{4} << 20U;
    BOOST_TEST(e->records_path() == root / "pci" / "0005:00:1f.0" / "resource2");
    file(e->doorbell_path(1), ak::proto::storage_vm_doorbell_size);
    file(e->records_path(), ak::proto::storage_vm_record_table_size);
    file(e->window_path(1), window_size);
    file(e->window_path(2), window_size);
    file(e->window_path(3), window_size);
    // The notify device's BAR0: function 1 gets its row of doorbells.
    BOOST_TEST(e->notify_path() == root / "pci" / "0005:00:1e.0" / "resource0");
    file(e->notify_path(), std::size_t{ak::proto::storage_vm_notify_slots} * 4);
    std::filesystem::create_directories(root / "sock" / "fn-1");
    // Function 1's tenant has windows 1 and 3.
    {
        const std::vector<std::uint32_t> windows{1, 3};
        const auto record = ak::proto::encode_window_record(windows);
        std::ofstream db{e->records_path(), std::ios::binary | std::ios::in | std::ios::out};
        db.seekp(static_cast<std::streamoff>(ak::proto::storage_vm_record_offset(1)));
        db.write(reinterpret_cast<const char*>(record.data()),
                 static_cast<std::streamsize>(record.size()));
    }

    const auto l = e->listen(1);
    BOOST_TEST(l.trid == "trtype:VFIOUSER traddr:" + (root / "sock" / "fn-1").native());
    BOOST_TEST(l.options.find("\"dma_windows\":true") != std::string::npos);
    BOOST_TEST(l.options.find("vsock_port") == std::string::npos);
    Volume v{'6', false};
    v.destroy();
    auto c = Volume::create(
        {.volume_id = v.id, .bdev_name = v.bdev, .listen = l.trid, .listen_options = l.options});
    BOOST_TEST_REQUIRE(c.has_value());
    v.controller = std::move(*c);
    // SPDK used the doorbell page, not a file of its own.
    BOOST_TEST(!std::filesystem::exists(root / "sock" / "fn-1" / "bar0"));
    BOOST_TEST(std::filesystem::exists(root / "sock" / "fn-1" / "cntrl"));

    namespace vfu = ak::test::vfu;
    {
        auto client = vfu::Client::unix((root / "sock" / "fn-1" / "cntrl").native());
        client->send_version();
        BOOST_TEST_REQUIRE(!client->recv().is_error);
        // SPDK calls the attach hook just after it answers the version, on
        // its own thread, so the windows can land a moment after the reply.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
        while ((e->windows_of(1).empty() || e->stats().windows_mapped < 2U) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
        BOOST_TEST((e->windows_of(1) == std::vector<std::uint32_t>{1, 3}));
        BOOST_TEST(e->stats().windows_mapped == 2U);
        // Window 3, its first 2 MiB: in the record, so it maps.
        client->send(
            VFIO_USER_DMA_MAP,
            vfu::dma_map_body({.addr = 0x40000000, .size = 2U << 20U, .offset = 0, .window = 3}));
        BOOST_TEST(!client->recv().is_error);
        // Window 2 exists, but it is another tenant's.
        client->send(
            VFIO_USER_DMA_MAP,
            vfu::dma_map_body({.addr = 0x80000000, .size = 2U << 20U, .offset = 0, .window = 2}));
        const auto r = client->recv();
        BOOST_TEST(r.is_error);
        // An fd-backed map is refused in window mode.
        client->send(VFIO_USER_DMA_MAP, vfu::dma_map_body({.addr = 0xC0000000,
                                                           .size = 0x1000,
                                                           .offset = 0,
                                                           .flags = VFIO_USER_F_DMA_REGION_READ,
                                                           .window = std::nullopt}));
        BOOST_TEST(client->recv().is_error);
    }
    BOOST_TEST(e->stats().attaches == 1U);
    BOOST_TEST(e->stats().bad_records == 0U);
#ifdef AK_HAS_VFU_DIRECT
    BOOST_TEST(e->stats().direct_attaches == 1U);
#endif
    v.destroy();
    {
        // hull marked the function held when it opened the windows.
        std::fstream rec{e->records_path(), std::ios::binary | std::ios::in | std::ios::out};
        rec.seekp(static_cast<std::streamoff>(ak::proto::storage_vm_held_offset(1)));
        rec.write("AKWH", 4);
    }
    e->release(1);
    BOOST_TEST(e->windows_of(1).empty());
    BOOST_TEST(e->stats().windows_mapped == 0U);
    // Let go: the held word is zero, so hull may unplug the windows.
    {
        std::ifstream rec{e->records_path(), std::ios::binary};
        rec.seekg(static_cast<std::streamoff>(ak::proto::storage_vm_held_offset(1)));
        std::array<char, 4> word{'x', 'x', 'x', 'x'};
        rec.read(word.data(), word.size());
        BOOST_TEST((word == std::array<char, 4>{}));
    }
    BOOST_TEST(e->stats().release_failures == 0U);
    e.reset();
    std::filesystem::remove_all(root);
}

// The same controller on its vsock port, as in the storage VM: replies
// carry no fds, and BAR0's region info still offers the doorbells for
// mmap (the relay swaps in hull's doorbell file). Needs vsock loopback.
BOOST_AUTO_TEST_CASE(storage_vm_controllers_listen_on_vsock) {
    BOOST_TEST_REQUIRE(app().ok());
    if (!ak::test::vfu::want_vsock()) {
        return;
    }
    const auto root =
        std::filesystem::temp_directory_path() / ("ak-svv-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    auto e = sb::StorageVmEndpoints::create({.pci_root = root, .notify_fd = -1});
    BOOST_TEST_REQUIRE(e != nullptr);
    constexpr std::uint16_t fn = 7;
    std::filesystem::create_directories(e->doorbell_path(fn).parent_path());
    std::ofstream{e->doorbell_path(fn)}.close();
    std::filesystem::resize_file(e->doorbell_path(fn), ak::proto::storage_vm_doorbell_size);
    const auto l = e->listen(fn);
    BOOST_TEST(l.trid == "trtype:VFIOUSER traddr:fn-7");
    BOOST_TEST(l.options.find("\"vsock_port\":4103") != std::string::npos);

    Volume v{'7', false};
    v.destroy();
    auto c = Volume::create(
        {.volume_id = v.id, .bdev_name = v.bdev, .listen = l.trid, .listen_options = l.options});
    BOOST_TEST_REQUIRE(c.has_value());
    v.controller = std::move(*c);
    {
        auto client = ak::test::vfu::Client::vsock(ak::proto::storage_vm_controller_port(fn));
        BOOST_TEST_REQUIRE(client != nullptr);
        client->send_version();
        BOOST_TEST_REQUIRE(!client->recv().is_error);
        vfio_region_info ri{};
        ri.argsz = sizeof(ri);
        ri.index = VFU_PCI_DEV_BAR0_REGION_IDX;
        client->send(VFIO_USER_DEVICE_GET_REGION_INFO, std::as_bytes(std::span{&ri, 1}));
        const auto r = client->recv();
        BOOST_TEST(!r.is_error);
        BOOST_TEST(r.fds == 0U);
    }
    // No record in the page: the client got no windows.
    BOOST_TEST(e->stats().attaches == 1U);
    BOOST_TEST(e->stats().bad_records == 1U);
    BOOST_TEST(e->windows_of(fn).empty());
    v.destroy();
    e->release(fn);
    e.reset();
    std::filesystem::remove_all(root);
}
