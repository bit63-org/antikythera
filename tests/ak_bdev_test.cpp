// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 7: the AK bdev in a running SPDK app.
// SPDK starts once for the whole module, with no hugepages and no PCI
// (anonymous memory, IOVA as VA), so it runs unprivileged on a CI VM.
// I/O goes through SPDK's bdev layer, as an NVMe-oF namespace would send
// it: the IEEE 1619 vector 10 ciphertext lands in the backend, reads come
// back decrypted on the reactor, requests past max_transfer_bytes are
// split by SPDK, trim follows the volume, and destroy closes the engine
// and frees the backend.

#define BOOST_TEST_MODULE ak_bdev_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <unistd.h>

#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/volume_engine.hpp"

extern "C" {
#include <spdk/bdev.h>
#include <spdk/bdev_module.h>
#include <spdk/env.h>
#include <spdk/event.h>
#include <spdk/thread.h>
}

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
using Bytes = std::vector<std::byte>;

namespace {

auto from_hex(std::string_view hex) -> Bytes {
    const auto nibble = [](char c) -> unsigned {
        return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>(c - 'a' + 10);
    };
    Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::byte>((nibble(hex[2 * i]) << 4U) | nibble(hex[(2 * i) + 1]));
    }
    return out;
}

// IEEE 1619-2007 Annex B vector 10 (as tests/xts_cipher_test.cpp).
constexpr std::string_view ieee_key =
    "2718281828459045235360287471352662497757247093699959574966967627"
    "3141592653589793238462643383279502884197169399375105820974944592";
constexpr std::uint64_t vector10_unit = 0xff;
constexpr std::string_view vector10_ciphertext =
    "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b"
    "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd"
    "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0"
    "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca"
    "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0"
    "b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f"
    "93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec"
    "583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a"
    "84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1"
    "505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae"
    "9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29"
    "a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac"
    "6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f"
    "645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385"
    "1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa"
    "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151";

constexpr std::uint32_t bs = 512;
constexpr std::uint64_t blocks = 2048;

auto counting(std::size_t size) -> Bytes {
    Bytes v(size);
    for (std::size_t i = 0; i < size; ++i) {
        v[i] = static_cast<std::byte>(i & 0xFFU);
    }
    return v;
}

class MemoryBackend final : public blk::SyncBlockBackend {
public:
    MemoryBackend(std::size_t bytes, bool trim, std::shared_ptr<std::atomic<bool>> gone)
        : data(bytes), _trim{trim}, _gone{std::move(gone)} {}
    MemoryBackend(const MemoryBackend&) = delete;
    auto operator=(const MemoryBackend&) -> MemoryBackend& = delete;
    MemoryBackend(MemoryBackend&&) = delete;
    auto operator=(MemoryBackend&&) -> MemoryBackend& = delete;
    ~MemoryBackend() override { _gone->store(true); }

    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override { return data.size(); }
    [[nodiscard]] auto read(std::uint64_t offset, std::span<std::byte> out)
        -> blk::BackendResult override {
        ++reads;
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
        return {};
    }
    [[nodiscard]] auto write(std::uint64_t offset, std::span<const std::byte> in)
        -> blk::BackendResult override {
        ++writes;
        std::ranges::copy(in, data.begin() + static_cast<std::ptrdiff_t>(offset));
        return {};
    }
    [[nodiscard]] auto flush() -> blk::BackendResult override {
        ++flushes;
        return {};
    }
    [[nodiscard]] auto supports_trim() const noexcept -> bool override { return _trim; }
    auto submit_discard(std::uint64_t offset, std::uint64_t length, blk::BackendCompletion done)
        -> void override {
        std::fill_n(data.begin() + static_cast<std::ptrdiff_t>(offset), length, std::byte{0});
        done({});
    }
    auto submit_write_zeroes(std::uint64_t offset, std::uint64_t length,
                             blk::BackendCompletion done) -> void override {
        submit_discard(offset, length, std::move(done));
    }

    Bytes data;
    std::atomic<int> reads{0};
    std::atomic<int> writes{0};
    std::atomic<int> flushes{0};

private:
    bool _trim;
    std::shared_ptr<std::atomic<bool>> _gone;
};

// SPDK on a thread of its own for the whole test module.
class App {
public:
    App() {
        _thread = std::thread{[this] {
            spdk_app_opts opts{};
            spdk_app_opts_init(&opts, sizeof(opts));
            opts.name = "ak_bdev_test";
            opts.no_huge = true;
            opts.mem_size = 1024;  // MiB of anonymous memory: iobuf pools take most
            opts.no_pci = true;
            opts.rpc_addr = nullptr;
            opts.reactor_mask = "0x1";
            opts.print_level = SPDK_LOG_WARN;
            // SPDK's default bdev_io pool is sized for a storage server;
            // a test needs a few hundred, which fit in the memory above.
            spdk_bdev_opts bopts{};
            spdk_bdev_get_opts(&bopts, sizeof(bopts));
            bopts.bdev_io_pool_size = 1024;
            bopts.bdev_io_cache_size = 64;
            // As the storage VM runs: no module reads a tenant's volume to
            // look for partition tables or RAID labels.
            bopts.bdev_auto_examine = false;
            static_cast<void>(spdk_bdev_set_opts(&bopts));
            const int rc = spdk_app_start(&opts, started, this);
            if (!_ready) {
                _started.set_value(false);
            }
            static_cast<void>(rc);
            spdk_app_fini();
        }};
        _ready_ok = _started.get_future().get();
    }
    App(const App&) = delete;
    auto operator=(const App&) -> App& = delete;
    App(App&&) = delete;
    auto operator=(App&&) -> App& = delete;
    ~App() {
        if (_ready_ok) {
            run([] { spdk_app_stop(0); });
        }
        _thread.join();
    }

    [[nodiscard]] auto ok() const -> bool { return _ready_ok; }

    // Runs `f` on the app thread and waits for it.
    auto run(std::move_only_function<void()> f) -> void {
        std::promise<void> done;
        auto fut = done.get_future();
        call([&f, &done] {
            f();
            done.set_value();
        });
        fut.wait();
    }

    // Runs `start(finish)` on the app thread; waits until finish(v) runs
    // (from any later callback on that thread) and returns v.
    template<typename T>
    auto await(std::move_only_function<void(std::move_only_function<void(T)>)> start) -> T {
        auto p = std::make_shared<std::promise<T>>();
        auto fut = p->get_future();
        call([&start, p] { start([p](T v) { p->set_value(std::move(v)); }); });
        BOOST_REQUIRE(fut.wait_for(std::chrono::seconds(20)) == std::future_status::ready);
        return fut.get();
    }

private:
    static auto started(void* arg) -> void {
        auto* self = static_cast<App*>(arg);
        self->_app_thread = spdk_get_thread();
        self->_ready = true;
        self->_started.set_value(true);
    }

    auto call(std::move_only_function<void()> f) -> void {
        auto* heap = new std::move_only_function<void()>(std::move(f));
        BOOST_REQUIRE(spdk_thread_send_msg(
                          _app_thread,
                          [](void* arg) {
                              auto* fn = static_cast<std::move_only_function<void()>*>(arg);
                              (*fn)();
                              delete fn;
                          },
                          heap) == 0);
    }

    std::thread _thread;
    std::promise<bool> _started;
    bool _ready{false};
    bool _ready_ok{false};
    spdk_thread* _app_thread{nullptr};
};

App* g_app = nullptr;

struct Global {
    std::unique_ptr<App> app;
    std::unique_ptr<blk::BackendWorker> worker;
    Global() {
        app = std::make_unique<App>();
        worker = blk::BackendWorker::create();
        g_app = app.get();
    }
    Global(const Global&) = delete;
    auto operator=(const Global&) -> Global& = delete;
    Global(Global&&) = delete;
    auto operator=(Global&&) -> Global& = delete;
    ~Global() {
        g_app = nullptr;
        app.reset();  // every AK bdev is destroyed by then
        worker.reset();
    }
};

Global* g_global = nullptr;

struct GlobalFixture {
    Global global;
    GlobalFixture() { g_global = &global; }
    GlobalFixture(const GlobalFixture&) = delete;
    auto operator=(const GlobalFixture&) -> GlobalFixture& = delete;
    GlobalFixture(GlobalFixture&&) = delete;
    auto operator=(GlobalFixture&&) -> GlobalFixture& = delete;
    ~GlobalFixture() { g_global = nullptr; }
};

// One AK bdev, open for writing, with a channel on the app thread.
struct Volume {
    std::string name;
    MemoryBackend* backend{nullptr};
    std::shared_ptr<std::atomic<bool>> gone = std::make_shared<std::atomic<bool>>(false);
    sb::AkBdev* ak{nullptr};
    spdk_bdev_desc* desc{nullptr};
    spdk_io_channel* ch{nullptr};

    explicit Volume(std::string n,
                    blk::VolumeParams params = {.block_size = bs, .num_blocks = blocks})
        : name{std::move(n)} {
        BOOST_REQUIRE(g_app != nullptr && g_app->ok());
        auto mem = std::make_unique<MemoryBackend>(params.num_blocks * params.block_size,
                                                   params.trim, gone);
        backend = mem.get();
        g_app->run([&] {
            auto r = sb::AkBdev::create({.name = name, .volume = params}, std::move(mem),
                                        *g_global->worker);
            BOOST_REQUIRE_MESSAGE(r.has_value(), "create failed");
            ak = *r;
            BOOST_REQUIRE(spdk_bdev_open_ext(
                              name.c_str(), true,
                              [](spdk_bdev_event_type /*t*/, spdk_bdev* /*b*/, void* /*ctx*/) {},
                              nullptr, &desc) == 0);
            ch = spdk_bdev_get_io_channel(desc);
            BOOST_REQUIRE(ch != nullptr);
        });
    }
    Volume(const Volume&) = delete;
    auto operator=(const Volume&) -> Volume& = delete;
    Volume(Volume&&) = delete;
    auto operator=(Volume&&) -> Volume& = delete;
    ~Volume() {
        if (ak != nullptr) {
            static_cast<void>(destroy());
        }
    }

    // Closes the descriptor and destroys the bdev; the destroy's result.
    auto destroy() -> int {
        const int rc = g_app->await<int>([this](std::move_only_function<void(int)> finish) {
            spdk_put_io_channel(ch);
            spdk_bdev_close(desc);
            sb::AkBdev::destroy(name, std::move(finish));
        });
        ak = nullptr;
        return rc;
    }

    enum class Op : std::uint8_t {
        read,
        write,
        flush,
        unmap
    };

    // One request through SPDK's bdev layer; whether it succeeded, or
    // nullopt when SPDK refused to submit it.
    auto io(Op op, std::uint64_t offset, std::uint64_t count, void* buf = nullptr)
        -> std::optional<bool> {
        return g_app->await<std::optional<bool>>(
            [&](std::move_only_function<void(std::optional<bool>)> finish) {
                auto* f = new std::move_only_function<void(std::optional<bool>)>(std::move(finish));
                const auto cb = [](spdk_bdev_io* io, bool ok, void* arg) {
                    spdk_bdev_free_io(io);
                    auto* fn =
                        static_cast<std::move_only_function<void(std::optional<bool>)>*>(arg);
                    (*fn)(ok);
                    delete fn;
                };
                int rc = 0;
                switch (op) {
                    case Op::read:
                        rc = spdk_bdev_read_blocks(desc, ch, buf, offset, count, cb, f);
                        break;
                    case Op::write:
                        rc = spdk_bdev_write_blocks(desc, ch, buf, offset, count, cb, f);
                        break;
                    case Op::flush:
                        rc = spdk_bdev_flush_blocks(desc, ch, offset, count, cb, f);
                        break;
                    case Op::unmap:
                        rc = spdk_bdev_unmap_blocks(desc, ch, offset, count, cb, f);
                        break;
                }
                if (rc != 0) {
                    (*f)(std::nullopt);
                    delete f;
                }
            });
    }
};

// SPDK-allocated I/O memory.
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

auto deliver(sb::AkBdev& b) -> void {
    const Bytes key = from_hex(ieee_key);
    BOOST_REQUIRE(b.engine().deliver_key(blk::XtsKey{key.data(), blk::xts_key_size}).has_value());
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(GlobalFixture);

BOOST_AUTO_TEST_CASE(spdk_starts) {
    BOOST_TEST_REQUIRE(g_app->ok());
}

BOOST_AUTO_TEST_CASE(registers_an_ak_bdev) {
    Volume v{"ak-reg"};
    g_app->run([&] {
        spdk_bdev* b = spdk_bdev_get_by_name("ak-reg");
        BOOST_REQUIRE(b != nullptr);
        BOOST_TEST(std::string_view{spdk_bdev_get_module_name(b)} == sb::module_name);
        BOOST_TEST(spdk_bdev_get_block_size(b) == bs);
        BOOST_TEST(spdk_bdev_get_num_blocks(b) == blocks);
        BOOST_TEST(spdk_bdev_has_write_cache(b));
        BOOST_TEST(spdk_bdev_io_type_supported(b, SPDK_BDEV_IO_TYPE_FLUSH));
        BOOST_TEST(!spdk_bdev_io_type_supported(b, SPDK_BDEV_IO_TYPE_UNMAP));
        BOOST_TEST(sb::AkBdev::find("ak-reg") == v.ak);
        BOOST_TEST(sb::AkBdev::find("no-such") == nullptr);
        // A second bdev of the same name is refused.
        const auto again = sb::AkBdev::create(
            {.name = "ak-reg", .volume = {.block_size = bs, .num_blocks = blocks}},
            std::make_unique<MemoryBackend>(blocks * bs, false,
                                            std::make_shared<std::atomic<bool>>(false)),
            *g_global->worker);
        BOOST_TEST((!again && again.error().kind == sb::AkBdevError::Kind::register_failed));
        const auto bad =
            sb::AkBdev::create({.name = "", .volume = {.block_size = bs, .num_blocks = blocks}},
                               std::make_unique<MemoryBackend>(
                                   blocks * bs, false, std::make_shared<std::atomic<bool>>(false)),
                               *g_global->worker);
        BOOST_TEST((!bad && bad.error().kind == sb::AkBdevError::Kind::bad_name));
        const auto small = sb::AkBdev::create(
            {.name = "ak-small", .volume = {.block_size = bs, .num_blocks = blocks}},
            std::make_unique<MemoryBackend>(bs, false, std::make_shared<std::atomic<bool>>(false)),
            *g_global->worker);
        BOOST_TEST((!small && small.error().kind == sb::AkBdevError::Kind::volume &&
                    small.error().volume == blk::VolumeError::backend_too_small));
    });
}

BOOST_AUTO_TEST_CASE(io_is_xts_on_the_worker) {
    Volume v{"ak-xts"};
    DmaBuffer buf{bs};
    const auto plain = counting(bs);
    std::ranges::copy(plain, buf.bytes().begin());
    // No key yet: refused, and nothing reaches the backend.
    BOOST_TEST((v.io(Volume::Op::write, vector10_unit, 1, buf.p) == std::optional{false}));
    BOOST_TEST(v.backend->writes.load() == 0);

    deliver(*v.ak);
    BOOST_TEST((v.io(Volume::Op::write, vector10_unit, 1, buf.p) == std::optional{true}));
    const auto at = static_cast<std::ptrdiff_t>(vector10_unit * bs);
    BOOST_TEST((Bytes(v.backend->data.begin() + at, v.backend->data.begin() + at + bs) ==
                from_hex(vector10_ciphertext)));
    // The initiator's buffer stays plaintext.
    BOOST_TEST((Bytes(buf.bytes().begin(), buf.bytes().end()) == plain));

    std::ranges::fill(buf.bytes(), std::byte{0});
    BOOST_TEST((v.io(Volume::Op::read, vector10_unit, 1, buf.p) == std::optional{true}));
    BOOST_TEST((Bytes(buf.bytes().begin(), buf.bytes().end()) == plain));
    BOOST_TEST((v.io(Volume::Op::flush, 0, blocks) == std::optional{true}));
    BOOST_TEST(v.backend->flushes.load() == 1);
    // Past the end: SPDK refuses it before the module sees it.
    BOOST_TEST(!v.io(Volume::Op::read, blocks, 1, buf.p).has_value());

    v.ak->engine().drop_key();
    BOOST_TEST((v.io(Volume::Op::read, vector10_unit, 1, buf.p) == std::optional{false}));
}

BOOST_AUTO_TEST_CASE(large_requests_are_split) {
    Volume v{"ak-split", {.block_size = bs, .num_blocks = blocks, .max_transfer_bytes = 4096}};
    deliver(*v.ak);
    constexpr std::size_t n = 64 * 1024;
    DmaBuffer buf{n};
    const auto plain = counting(n);
    std::ranges::copy(plain, buf.bytes().begin());
    BOOST_TEST((v.io(Volume::Op::write, 100, n / bs, buf.p) == std::optional{true}));
    BOOST_TEST(v.backend->writes.load() == static_cast<int>(n / 4096));
    std::ranges::fill(buf.bytes(), std::byte{0});
    BOOST_TEST((v.io(Volume::Op::read, 100, n / bs, buf.p) == std::optional{true}));
    BOOST_TEST((Bytes(buf.bytes().begin(), buf.bytes().end()) == plain));
    BOOST_TEST(v.ak->engine().counters().completed == 2 * (n / 4096));
}

BOOST_AUTO_TEST_CASE(trim_volumes_unmap) {
    Volume v{"ak-trim", {.block_size = bs, .num_blocks = blocks, .trim = true}};
    deliver(*v.ak);
    g_app->run([] {
        BOOST_TEST(
            spdk_bdev_io_type_supported(spdk_bdev_get_by_name("ak-trim"), SPDK_BDEV_IO_TYPE_UNMAP));
    });
    DmaBuffer buf{4 * bs};
    std::ranges::copy(counting(4 * bs), buf.bytes().begin());
    BOOST_TEST((v.io(Volume::Op::write, 8, 4, buf.p) == std::optional{true}));
    BOOST_TEST((v.io(Volume::Op::unmap, 9, 2) == std::optional{true}));
    BOOST_TEST((v.io(Volume::Op::read, 8, 4, buf.p) == std::optional{true}));
    const auto b = buf.bytes();
    BOOST_TEST(
        std::ranges::all_of(b.subspan(bs, 2 * bs), [](std::byte x) { return x == std::byte{0}; }));
    BOOST_TEST((Bytes(b.begin(), b.begin() + bs) == Bytes(counting(bs))));
    BOOST_TEST(v.ak->engine().counters().zero_blocks == 2U);

    Volume plain{"ak-notrim"};
    // SPDK passes it on; the module fails it.
    BOOST_TEST((plain.io(Volume::Op::unmap, 0, 1) == std::optional{false}));
    BOOST_TEST(plain.ak->engine().counters().unsupported == 1U);
}

BOOST_AUTO_TEST_CASE(destroy_closes_the_engine) {
    auto v = std::make_unique<Volume>("ak-destroy");
    deliver(*v->ak);
    auto gone = v->gone;
    BOOST_TEST(!gone->load());
    BOOST_TEST(v->destroy() == 0);
    BOOST_TEST(gone->load());
    g_app->run([] { BOOST_TEST(sb::AkBdev::find("ak-destroy") == nullptr); });
    v.reset();
    const int rc = g_app->await<int>([](std::move_only_function<void(int)> finish) {
        sb::AkBdev::destroy("ak-destroy", std::move(finish));
    });
    BOOST_TEST(rc == -ENODEV);
    BOOST_TEST(g_global->worker->engines() == 0U);
}
