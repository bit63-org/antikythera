// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 7: the volume engine behind the AK
// bdev. XTS against IEEE 1619 vector 10 through a memory backend, key
// rules, range checks, trim and the zero-block rule, scatter and gather,
// an asynchronous backend completing on the worker, a key dropped under
// an in-flight read, close waiting for the backend, and the worker pool.

#define BOOST_TEST_MODULE volume_engine_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <mutex>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <sys/eventfd.h>
#include <unistd.h>

#include "oar/blk/volume_engine.hpp"
#include "test_support.hpp"

namespace blk = ak::oar::blk;
using ak::test::unit_timeout_seconds;
using blk::IoStatus;
using blk::IoType;
using Bytes = std::vector<std::byte>;

namespace ak::oar::blk {
auto operator<<(std::ostream& os, IoStatus s) -> std::ostream& {
    return os << to_string(s);
}
auto operator<<(std::ostream& os, VolumeError e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::oar::blk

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

auto counting(std::size_t size) -> Bytes {
    Bytes v(size);
    for (std::size_t i = 0; i < size; ++i) {
        v[i] = static_cast<std::byte>(i & 0xFFU);
    }
    return v;
}

struct Key {
    Bytes bytes = from_hex(ieee_key);
    [[nodiscard]] auto span() const -> blk::XtsKey {
        return blk::XtsKey{bytes.data(), blk::xts_key_size};
    }
};

// The worker thread reads and writes it; the test looks once requests end.
class MemoryBackend final : public blk::SyncBlockBackend {
public:
    explicit MemoryBackend(std::size_t bytes, bool trim = false) : data(bytes), _trim{trim} {}
    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override { return data.size(); }
    [[nodiscard]] auto read(std::uint64_t offset, std::span<std::byte> out)
        -> blk::BackendResult override {
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
        return {};
    }
    [[nodiscard]] auto write(std::uint64_t offset, std::span<const std::byte> in)
        -> blk::BackendResult override {
        if (fail_writes) {
            return std::unexpected(blk::BackendError::io);
        }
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
    std::atomic<int> flushes{0};
    std::atomic<bool> fail_writes{false};

private:
    bool _trim;
};

// Holds every operation until the test releases it; then the worker's
// next poll() (woken through the eventfd) runs its completion.
class GatedBackend final : public blk::BlockBackend {
public:
    explicit GatedBackend(std::size_t bytes)
        : data(bytes), _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    GatedBackend(const GatedBackend&) = delete;
    auto operator=(const GatedBackend&) -> GatedBackend& = delete;
    GatedBackend(GatedBackend&&) = delete;
    auto operator=(GatedBackend&&) -> GatedBackend& = delete;
    ~GatedBackend() override {
        destroyed->store(true);
        ::close(_fd);
    }

    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override { return data.size(); }
    auto submit_read(std::uint64_t offset, std::span<std::byte> out, blk::BackendCompletion done)
        -> void override {
        hold(
            [this, offset, out] {
                std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(offset), out.size(),
                            out.begin());
            },
            std::move(done));
    }
    auto submit_write(std::uint64_t offset, std::span<const std::byte> in,
                      blk::BackendCompletion done) -> void override {
        hold([this, offset,
              in] { std::ranges::copy(in, data.begin() + static_cast<std::ptrdiff_t>(offset)); },
             std::move(done));
    }
    auto submit_flush(blk::BackendCompletion done) -> void override {
        hold([] {}, std::move(done));
    }
    [[nodiscard]] auto poll() -> bool override {
        std::uint64_t v = 0;
        static_cast<void>(::read(_fd, &v, sizeof(v)));
        std::vector<Op> ready;
        {
            const std::lock_guard lock{_mutex};
            while (_released > 0 && !_ops.empty()) {
                ready.push_back(std::move(_ops.front()));
                _ops.erase(_ops.begin());
                --_released;
            }
        }
        for (auto& op : ready) {
            op.effect();
            op.done({});
        }
        const std::lock_guard lock{_mutex};
        return !_ops.empty();
    }
    [[nodiscard]] auto wake_fd() const noexcept -> int override { return _fd; }

    // From the test thread.
    auto release(int n = 1) -> void {
        {
            const std::lock_guard lock{_mutex};
            _released += n;
        }
        const std::uint64_t one = 1;
        static_cast<void>(::write(_fd, &one, sizeof(one)));
    }
    auto held() -> std::size_t {
        const std::lock_guard lock{_mutex};
        return _ops.size();
    }

    Bytes data;
    std::shared_ptr<std::atomic<bool>> destroyed = std::make_shared<std::atomic<bool>>(false);

private:
    struct Op {
        std::move_only_function<void()> effect;
        blk::BackendCompletion done;
    };
    auto hold(std::move_only_function<void()> effect, blk::BackendCompletion done) -> void {
        const std::lock_guard lock{_mutex};
        _ops.push_back(Op{std::move(effect), std::move(done)});
    }

    std::mutex _mutex;
    std::vector<Op> _ops;
    int _released{0};
    int _fd;
};

// A request whose status the test can wait for.
struct Pending {
    std::shared_ptr<std::promise<IoStatus>> promise = std::make_shared<std::promise<IoStatus>>();
    std::future<IoStatus> future = promise->get_future();

    [[nodiscard]] auto wait() -> IoStatus {
        BOOST_REQUIRE(future.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
        return future.get();
    }
    [[nodiscard]] auto ready() -> bool {
        return future.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready;
    }
};

auto submit(blk::VolumeEngine& e, IoType type, std::uint64_t offset, std::uint64_t blocks,
            std::vector<iovec> iov = {}) -> Pending {
    Pending p;
    e.submit(blk::IoRequest{.type = type,
                            .offset_blocks = offset,
                            .num_blocks = blocks,
                            .iov = std::move(iov),
                            .done = [pr = p.promise](IoStatus s) { pr->set_value(s); }});
    return p;
}

auto io(IoType type, blk::VolumeEngine& e, std::uint64_t offset, std::span<std::byte> buf)
    -> IoStatus {
    const auto bs = e.params().block_size;
    return submit(e, type, offset, buf.size() / bs, {iovec{buf.data(), buf.size()}}).wait();
}

struct Fixture {
    std::unique_ptr<blk::BackendWorker> worker = blk::BackendWorker::create();
    Fixture() { BOOST_REQUIRE(worker); }
};

auto make(blk::BackendWorker& w, std::unique_ptr<blk::BlockBackend> backend,
          blk::VolumeParams params) -> std::unique_ptr<blk::VolumeEngine> {
    auto e = blk::VolumeEngine::create(params, std::move(backend), w);
    BOOST_REQUIRE_MESSAGE(e.has_value(), "create: " << blk::to_string(e.error()));
    return std::move(*e);
}

constexpr std::uint32_t bs512 = 512;
constexpr std::uint64_t blocks = 1024;

}  // namespace

BOOST_FIXTURE_TEST_SUITE(volume_engine, Fixture)

BOOST_AUTO_TEST_CASE(writes_are_xts_under_the_volume_key,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto mem = std::make_unique<MemoryBackend>(blocks * bs512);
    auto* backend = mem.get();
    auto e = make(*worker, std::move(mem), {.block_size = bs512, .num_blocks = blocks});
    const Key key;
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());
    BOOST_TEST(e->holds_key());

    // Data unit number = block number: vector 10's ciphertext lands at
    // block 0xff, byte for byte.
    auto plain = counting(bs512);
    auto buf = plain;
    BOOST_TEST(io(IoType::write, *e, vector10_unit, buf) == IoStatus::ok);
    BOOST_TEST(buf == plain);  // the caller's buffer is never encrypted in place
    const auto at = static_cast<std::ptrdiff_t>(vector10_unit * bs512);
    const Bytes stored(backend->data.begin() + at, backend->data.begin() + at + bs512);
    BOOST_TEST(stored == from_hex(vector10_ciphertext));

    Bytes back(bs512);
    BOOST_TEST(io(IoType::read, *e, vector10_unit, back) == IoStatus::ok);
    BOOST_TEST(back == plain);
    BOOST_TEST(submit(*e, IoType::flush, 0, 0).wait() == IoStatus::ok);
    BOOST_TEST(backend->flushes.load() == 1);
    BOOST_TEST(e->counters().completed == 3U);
}

BOOST_AUTO_TEST_CASE(scatter_and_gather_follow_the_iovecs,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto e = make(*worker, std::make_unique<MemoryBackend>(blocks * 4096),
                  {.block_size = 4096, .num_blocks = blocks});
    const Key key;
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());
    auto plain = counting(3 * 4096);
    // Uneven pieces that straddle block boundaries.
    std::vector<iovec> out{
        {plain.data(), 100}, {plain.data() + 100, 5000}, {plain.data() + 5100, (3 * 4096) - 5100}};
    BOOST_TEST(submit(*e, IoType::write, 7, 3, out).wait() == IoStatus::ok);
    Bytes back(3 * 4096);
    std::vector<iovec> in{{back.data(), 4096 + 1}, {back.data() + 4097, (2 * 4096) - 1}};
    BOOST_TEST(submit(*e, IoType::read, 7, 3, in).wait() == IoStatus::ok);
    BOOST_TEST(back == plain);
    // iovecs shorter than the request fail it.
    BOOST_TEST(submit(*e, IoType::read, 7, 3, {{back.data(), 4096}}).wait() == IoStatus::failed);
}

BOOST_AUTO_TEST_CASE(key_rules, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto mem = std::make_unique<MemoryBackend>(blocks * bs512);
    auto* backend = mem.get();
    auto e = make(*worker, std::move(mem), {.block_size = bs512, .num_blocks = blocks});
    Bytes buf(bs512);
    BOOST_TEST(io(IoType::read, *e, 0, buf) == IoStatus::no_key);
    BOOST_TEST(io(IoType::write, *e, 0, buf) == IoStatus::no_key);

    // Equal halves are refused, and leave no key behind.
    Bytes weak(blk::xts_key_size, std::byte{0x11});
    BOOST_TEST((e->deliver_key(blk::XtsKey{weak.data(), blk::xts_key_size}).error() ==
                blk::KeyError::rejected));
    BOOST_TEST(!e->holds_key());

    const Key key;
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());
    BOOST_TEST((e->deliver_key(key.span()).error() == blk::KeyError::occupied));
    auto plain = counting(bs512);
    BOOST_TEST(io(IoType::write, *e, 3, plain) == IoStatus::ok);

    e->drop_key();
    BOOST_TEST(!e->holds_key());
    BOOST_TEST(io(IoType::read, *e, 3, buf) == IoStatus::no_key);
    // Flush needs no key; neither does it see plaintext.
    BOOST_TEST(submit(*e, IoType::flush, 0, 0).wait() == IoStatus::ok);
    BOOST_TEST(e->counters().no_key == 3U);

    // A key delivered again reads what the first wrote.
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());
    BOOST_TEST(io(IoType::read, *e, 3, buf) == IoStatus::ok);
    BOOST_TEST(buf == plain);

    backend->fail_writes = true;
    BOOST_TEST(io(IoType::write, *e, 3, plain) == IoStatus::failed);
}

BOOST_AUTO_TEST_CASE(ranges_are_checked, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto e = make(*worker, std::make_unique<MemoryBackend>(blocks * bs512),
                  {.block_size = bs512, .num_blocks = blocks, .max_transfer_bytes = 8 * bs512});
    const Key key;
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());
    Bytes buf(16 * bs512);
    BOOST_TEST(io(IoType::read, *e, blocks - 1, std::span{buf}.first(bs512)) == IoStatus::ok);
    BOOST_TEST(io(IoType::read, *e, blocks, std::span{buf}.first(bs512)) == IoStatus::out_of_range);
    BOOST_TEST(io(IoType::read, *e, blocks - 1, std::span{buf}.first(2 * bs512)) ==
               IoStatus::out_of_range);
    BOOST_TEST(submit(*e, IoType::read, UINT64_MAX, 2, {{buf.data(), 2 * bs512}}).wait() ==
               IoStatus::out_of_range);
    // Longer than max_transfer_bytes.
    BOOST_TEST(io(IoType::write, *e, 0, buf) == IoStatus::out_of_range);
    BOOST_TEST(io(IoType::write, *e, 0, std::span{buf}.first(8 * bs512)) == IoStatus::ok);
}

BOOST_AUTO_TEST_CASE(trim_reads_back_zeros, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto mem = std::make_unique<MemoryBackend>(blocks * bs512, true);
    auto* backend = mem.get();
    auto e =
        make(*worker, std::move(mem), {.block_size = bs512, .num_blocks = blocks, .trim = true});
    const Key key;
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());
    auto plain = counting(4 * bs512);
    BOOST_TEST(io(IoType::write, *e, 10, plain) == IoStatus::ok);
    BOOST_TEST(submit(*e, IoType::unmap, 11, 1).wait() == IoStatus::ok);
    BOOST_TEST(submit(*e, IoType::write_zeroes, 13, 1).wait() == IoStatus::ok);
    BOOST_TEST(std::ranges::all_of(std::span{backend->data}.subspan(11 * bs512, bs512),
                                   [](std::byte b) { return b == std::byte{0}; }));

    Bytes back(4 * bs512);
    BOOST_TEST(io(IoType::read, *e, 10, back) == IoStatus::ok);
    const Bytes zeros(bs512);
    BOOST_TEST(
        (Bytes(back.begin(), back.begin() + bs512) == Bytes(plain.begin(), plain.begin() + bs512)));
    BOOST_TEST((Bytes(back.begin() + bs512, back.begin() + (2 * bs512)) == zeros));
    BOOST_TEST((Bytes(back.begin() + (2 * bs512), back.begin() + (3 * bs512)) ==
                Bytes(plain.begin() + (2 * bs512), plain.begin() + (3 * bs512))));
    BOOST_TEST((Bytes(back.begin() + (3 * bs512), back.end()) == zeros));
    BOOST_TEST(e->counters().zero_blocks == 2U);

    // Trim on a volume without it.
    auto plain_e = make(*worker, std::make_unique<MemoryBackend>(blocks * bs512, true),
                        {.block_size = bs512, .num_blocks = blocks});
    BOOST_TEST(submit(*plain_e, IoType::unmap, 0, 1).wait() == IoStatus::unsupported);
}

BOOST_AUTO_TEST_CASE(parameters_are_checked, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto err = [this](blk::VolumeParams p, std::size_t bytes = blocks * bs512,
                            bool trim = false) {
        auto e =
            blk::VolumeEngine::create(p, std::make_unique<MemoryBackend>(bytes, trim), *worker);
        return e ? std::optional<blk::VolumeError>{} : std::optional{e.error()};
    };
    BOOST_TEST(
        (err({.block_size = 1024, .num_blocks = blocks}) == blk::VolumeError::bad_block_size));
    BOOST_TEST((err({.block_size = bs512, .num_blocks = blocks, .max_transfer_bytes = 0}) ==
                blk::VolumeError::bad_transfer));
    BOOST_TEST((err({.block_size = 4096, .num_blocks = 8, .max_transfer_bytes = 6000}, 8 * 4096) ==
                blk::VolumeError::bad_transfer));
    BOOST_TEST((err({.block_size = bs512,
                     .num_blocks = blocks,
                     .max_transfer_bytes = blk::max_bounce_bytes + bs512}) ==
                blk::VolumeError::bad_transfer));
    BOOST_TEST((err({.block_size = bs512, .num_blocks = 0}) == blk::VolumeError::empty));
    BOOST_TEST((err({.block_size = bs512, .num_blocks = blocks + 1}) ==
                blk::VolumeError::backend_too_small));
    BOOST_TEST((err({.block_size = bs512, .num_blocks = blocks, .trim = true}) ==
                blk::VolumeError::trim_unsupported));
    BOOST_TEST(
        !err({.block_size = bs512, .num_blocks = blocks, .trim = true}, blocks * bs512, true));
    auto none = blk::VolumeEngine::create({.block_size = bs512, .num_blocks = 1}, nullptr, *worker);
    BOOST_TEST((none.error() == blk::VolumeError::backend_missing));
}

BOOST_AUTO_TEST_CASE(async_backends_complete_on_the_worker,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto gated = std::make_unique<GatedBackend>(blocks * bs512);
    auto* backend = gated.get();
    auto destroyed = backend->destroyed;
    auto e = make(*worker, std::move(gated), {.block_size = bs512, .num_blocks = blocks});
    const Key key;
    BOOST_REQUIRE(e->deliver_key(key.span()).has_value());

    auto plain = counting(bs512);
    auto w = submit(*e, IoType::write, 5, 1, {{plain.data(), plain.size()}});
    Bytes back(bs512);
    auto r = submit(*e, IoType::read, 5, 1, {{back.data(), back.size()}});
    for (int i = 0; i < 1000 && backend->held() < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    BOOST_TEST_REQUIRE(backend->held() == 2U);
    BOOST_TEST(!w.ready());
    backend->release(2);
    BOOST_TEST(w.wait() == IoStatus::ok);
    BOOST_TEST(r.wait() == IoStatus::ok);
    BOOST_TEST(back == plain);
    BOOST_TEST(e->counters().parked == 2U);

    // A key dropped while a read is in the backend: the read fails rather
    // than hand back ciphertext.
    std::ranges::fill(back, std::byte{0});
    r = submit(*e, IoType::read, 5, 1, {{back.data(), back.size()}});
    for (int i = 0; i < 1000 && backend->held() < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    e->drop_key();
    backend->release();
    BOOST_TEST(r.wait() == IoStatus::failed);
    BOOST_TEST(std::ranges::all_of(back, [](std::byte b) { return b == std::byte{0}; }));

    // close() waits for the backend's requests in flight, then destroys it.
    auto f = submit(*e, IoType::flush, 0, 0);
    for (int i = 0; i < 1000 && backend->held() < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    std::promise<void> closed;
    auto closed_f = closed.get_future();
    e->close([&closed] { closed.set_value(); });
    BOOST_TEST((closed_f.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout));
    BOOST_TEST(!destroyed->load());
    backend->release();
    BOOST_TEST(f.wait() == IoStatus::ok);
    BOOST_TEST((closed_f.wait_for(std::chrono::seconds(10)) == std::future_status::ready));
    BOOST_TEST(destroyed->load());
    BOOST_TEST(submit(*e, IoType::flush, 0, 0).wait() == IoStatus::failed);
    e.reset();
    BOOST_TEST(worker->engines() == 0U);
}

BOOST_AUTO_TEST_CASE(pool_spreads_volumes, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto pool = blk::BackendWorkerPool::create(2);
    BOOST_REQUIRE(pool.has_value());
    BOOST_TEST(!blk::BackendWorkerPool::create(0).has_value());
    std::vector<std::unique_ptr<blk::VolumeEngine>> engines;
    std::vector<blk::BackendWorker*> picked;
    for (int i = 0; i < 4; ++i) {
        auto& w = pool->pick();
        picked.push_back(&w);
        engines.push_back(make(w, std::make_unique<MemoryBackend>(blocks * bs512),
                               {.block_size = bs512, .num_blocks = blocks}));
    }
    BOOST_TEST(picked[0] != picked[1]);
    BOOST_TEST(picked[0] == picked[2]);
    BOOST_TEST(picked[1] == picked[3]);
    engines.clear();  // destroyed before the pool's workers
}

BOOST_AUTO_TEST_SUITE_END()
