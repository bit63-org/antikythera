// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 8: local volumes on a drive. Malloc
// bdevs stand in for the NVMe drives (tests/spdk_test_app.hpp starts SPDK
// with them): a store is made and loaded again, a thin volume is created
// with oar-blk's header and served through a VolumeEngine (XTS on the
// worker, blob I/O on the store's thread), its header and data survive
// an unload, trim reads back zeros, erase overwrites the header and frees
// the space, and the store's rules (busy, exists, not found, block size,
// image volumes, a drive with no store) hold.

#define BOOST_TEST_MODULE lvol_backend_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "oar/blk/file_backend.hpp"
#include "oar/blk/spdk/lvol_backend.hpp"
#include "oar/blk/volume_engine.hpp"
#include "spdk_test_app.hpp"

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
using Bytes = std::vector<std::byte>;
using Store = std::unique_ptr<sb::VolumeStore>;
using Backend = std::expected<std::unique_ptr<sb::LvolBackend>, sb::LvolFailure>;

namespace ak::oar::blk {
auto operator<<(std::ostream& os, IoStatus s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace ak::oar::blk

namespace {

constexpr std::uint64_t mib = 1U << 20U;

// Two stand-in drives: 4 KiB and 512-byte blocks, 64 MiB each.
constexpr const char* drives_config = R"({
  "subsystems": [
    {
      "subsystem": "bdev",
      "config": [
        {"method": "bdev_malloc_create",
         "params": {"name": "Drive4k", "num_blocks": 16384, "block_size": 4096}},
        {"method": "bdev_malloc_create",
         "params": {"name": "Drive512", "num_blocks": 131072, "block_size": 512}},
        {"method": "bdev_malloc_create",
         "params": {"name": "Blank", "num_blocks": 4096, "block_size": 4096}}
      ]
    }
  ]
})";

struct Global {
    std::unique_ptr<ak::test::SpdkApp> app = std::make_unique<ak::test::SpdkApp>(drives_config);
    std::unique_ptr<blk::BackendWorker> worker = blk::BackendWorker::create();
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

auto metadata(std::uint64_t id, std::uint64_t capacity_bytes, std::uint32_t lbs = 4096)
    -> blk::VolumeMetadata {
    blk::VolumeMetadata m;
    m.volume_id = id;
    m.owner_vm = 0x1234;
    m.capacity_sectors = capacity_bytes / blk::sector_size;
    m.logical_block_size = lbs;
    m.wrapped_key.assign(95, std::byte{0x5A});
    return m;
}

auto init(const char* drive) -> Store {
    auto r = g->app->await<std::expected<Store, int>>([drive](auto finish) {
        sb::VolumeStore::init(drive, sb::default_cluster_bytes, std::move(finish));
    });
    BOOST_REQUIRE_MESSAGE(r.has_value(), "init " << drive << ": " << r.error());
    return std::move(*r);
}

auto load(const char* drive) -> std::expected<Store, int> {
    return g->app->await<std::expected<Store, int>>(
        [drive](auto finish) { sb::VolumeStore::load(drive, std::move(finish)); });
}

auto unload(Store s) -> int {
    return g->app->await<int>(
        [&s](auto finish) { sb::VolumeStore::unload(std::move(s), std::move(finish)); });
}

auto create(sb::VolumeStore& s, const blk::VolumeMetadata& m) -> Backend {
    return g->app->await<Backend>([&](auto finish) { s.create(m, std::move(finish)); });
}

auto open(sb::VolumeStore& s, std::uint64_t id) -> Backend {
    return g->app->await<Backend>([&](auto finish) { s.open(id, std::move(finish)); });
}

auto erase(sb::VolumeStore& s, std::uint64_t id) -> std::expected<void, sb::LvolFailure> {
    return g->app->await<std::expected<void, sb::LvolFailure>>(
        [&](auto finish) { s.erase(id, std::move(finish)); });
}

auto kind(const Backend& b) -> std::optional<sb::LvolFailure::Kind> {
    return b ? std::nullopt : std::optional{b.error().kind};
}

// A volume served as the AK bdev would: engine on the worker, key in.
auto engine(std::unique_ptr<sb::LvolBackend> b) -> std::unique_ptr<blk::VolumeEngine> {
    const auto& m = b->metadata();
    const blk::VolumeParams p{
        .block_size = m.logical_block_size,
        .num_blocks = (m.capacity_sectors * blk::sector_size) / m.logical_block_size,
        .trim = true};
    auto e = blk::VolumeEngine::create(p, std::move(b), *g->worker);
    BOOST_REQUIRE(e.has_value());
    Bytes key(blk::xts_key_size);
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::byte>(i + 1);
    }
    BOOST_REQUIRE((*e)->deliver_key(blk::XtsKey{key.data(), blk::xts_key_size}).has_value());
    return std::move(*e);
}

auto io(blk::VolumeEngine& e, blk::IoType type, std::uint64_t block, std::span<std::byte> buf)
    -> blk::IoStatus {
    std::promise<blk::IoStatus> p;
    auto f = p.get_future();
    const auto bs = e.params().block_size;
    e.submit(blk::IoRequest{.type = type,
                            .offset_blocks = block,
                            .num_blocks = type == blk::IoType::flush ? 0 : buf.size() / bs,
                            .iov = {iovec{buf.data(), buf.size()}},
                            .done = [&p](blk::IoStatus s) { p.set_value(s); }});
    return f.get();
}

auto trim(blk::VolumeEngine& e, std::uint64_t block, std::uint64_t blocks) -> blk::IoStatus {
    std::promise<blk::IoStatus> p;
    auto f = p.get_future();
    e.submit(blk::IoRequest{.type = blk::IoType::unmap,
                            .offset_blocks = block,
                            .num_blocks = blocks,
                            .done = [&p](blk::IoStatus s) { p.set_value(s); }});
    return f.get();
}

auto pattern(std::size_t n, unsigned seed) -> Bytes {
    Bytes v(n);
    for (std::size_t i = 0; i < n; ++i) {
        v[i] = static_cast<std::byte>((i * 7U + seed) & 0xFFU);
    }
    return v;
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(GlobalFixture);

BOOST_AUTO_TEST_CASE(spdk_starts_with_its_drives) {
    BOOST_TEST_REQUIRE(g->app->ok());
}

BOOST_AUTO_TEST_CASE(a_volume_lives_on_the_drive) {
    auto store = init("Drive4k");
    const std::uint64_t total = store->total_bytes();
    BOOST_TEST(total > 60 * mib);
    BOOST_TEST(store->free_bytes() == total);
    BOOST_TEST(store->volumes().empty());

    // Thin: 32 MiB of volume takes no clusters until written.
    const auto m = metadata(41, 32 * mib);
    auto b = create(*store, m);
    BOOST_REQUIRE_MESSAGE(b.has_value(), "create: " << sb::to_string(b.error().kind));
    BOOST_TEST((*b)->size_bytes() == 32 * mib);
    BOOST_TEST(((*b)->metadata() == m));
    BOOST_TEST(store->total_bytes() - store->free_bytes() <= 1 * mib);  // the header's cluster
    BOOST_TEST((kind(open(*store, 41)) == sb::LvolFailure::Kind::busy));
    BOOST_TEST((kind(create(*store, m)) == sb::LvolFailure::Kind::exists));

    auto e = engine(std::move(*b));
    auto data = pattern(64 * 1024, 3);
    BOOST_TEST(io(*e, blk::IoType::write, 100, data) == blk::IoStatus::ok);
    BOOST_TEST(io(*e, blk::IoType::flush, 0, {}) == blk::IoStatus::ok);
    Bytes back(data.size());
    BOOST_TEST(io(*e, blk::IoType::read, 100, back) == blk::IoStatus::ok);
    BOOST_TEST(back == data);
    // Unwritten blocks of a thin volume are zeros, and stay zeros.
    Bytes fresh(4096, std::byte{0xEE});
    BOOST_TEST(io(*e, blk::IoType::read, 5000, fresh) == blk::IoStatus::ok);
    BOOST_TEST(std::ranges::all_of(fresh, [](std::byte x) { return x == std::byte{0}; }));
    // Trim reads back zeros.
    BOOST_TEST(trim(*e, 101, 2) == blk::IoStatus::ok);
    BOOST_TEST(io(*e, blk::IoType::read, 100, back) == blk::IoStatus::ok);
    BOOST_TEST(
        (Bytes(back.begin(), back.begin() + 4096) == Bytes(data.begin(), data.begin() + 4096)));
    BOOST_TEST(std::ranges::all_of(std::span{back}.subspan(4096, 8192),
                                   [](std::byte x) { return x == std::byte{0}; }));
    e.reset();  // closes the backend, and so the blob

    // Unload and load: the index, header and data come back.
    BOOST_TEST(unload(std::move(store)) == 0);
    auto again = load("Drive4k");
    BOOST_REQUIRE(again.has_value());
    store = std::move(*again);
    BOOST_TEST((store->volumes() == std::vector<std::uint64_t>{41}));
    b = open(*store, 41);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(((*b)->metadata() == m));
    e = engine(std::move(*b));
    std::ranges::fill(back, std::byte{0});
    BOOST_TEST(io(*e, blk::IoType::read, 100, std::span{back}.first(4096)) == blk::IoStatus::ok);
    BOOST_TEST(
        (Bytes(back.begin(), back.begin() + 4096) == Bytes(data.begin(), data.begin() + 4096)));

    // Erase: refused while open; then the header is gone and so is the space.
    BOOST_TEST((erase(*store, 41).error().kind == sb::LvolFailure::Kind::busy));
    e.reset();
    BOOST_TEST(erase(*store, 41).has_value());
    BOOST_TEST(store->volumes().empty());
    BOOST_TEST(store->free_bytes() == total);
    BOOST_TEST((kind(open(*store, 41)) == sb::LvolFailure::Kind::not_found));
    BOOST_TEST((erase(*store, 41).error().kind == sb::LvolFailure::Kind::not_found));
    BOOST_TEST(unload(std::move(store)) == 0);
    again = load("Drive4k");
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((*again)->volumes().empty());
    BOOST_TEST(unload(std::move(*again)) == 0);
}

BOOST_AUTO_TEST_CASE(the_store_keeps_its_rules) {
    auto store = init("Drive4k");
    // A 512-byte volume on a drive of 4 KiB blocks cannot be addressed.
    auto b = create(*store, metadata(7, 8 * mib, 512));
    BOOST_TEST((kind(b) == sb::LvolFailure::Kind::bad_metadata));
    BOOST_TEST((b.error().metadata == blk::MetadataError::bad_block_size));
    // Not a valid header.
    auto bad = metadata(0, 8 * mib);
    BOOST_TEST((kind(create(*store, bad)) == sb::LvolFailure::Kind::bad_metadata));
    // An image volume's header names its image, and its data area is the
    // overlay of whoever opens it (LazyImageBackend over this backend).
    auto image = metadata(8, 8 * mib);
    image.image = blk::ImageSource{.store_id = 1};
    image.image->name.fill(std::byte{1});
    auto iv = create(*store, image);
    BOOST_REQUIRE(iv.has_value());
    BOOST_TEST(((*iv)->metadata().image.has_value()));
    iv = {};
    auto reopened = open(*store, 8);
    BOOST_REQUIRE(reopened.has_value());
    BOOST_TEST(((*reopened)->metadata().image->store_id == 1U));
    reopened = {};
    BOOST_TEST((kind(open(*store, 9)) == sb::LvolFailure::Kind::not_found));
    // More than the drive holds is fine: thin.
    b = create(*store, metadata(10, 1024 * mib));
    BOOST_TEST(b.has_value());
    b = {};
    BOOST_TEST(unload(std::move(store)) == 0);

    // A drive with no store on it is not loaded as one.
    BOOST_TEST(!load("Blank").has_value());
    BOOST_TEST(!load("NoSuchDrive").has_value());
    // Clusters are powers of two.
    auto r = g->app->await<std::expected<Store, int>>(
        [](auto finish) { sb::VolumeStore::init("Drive4k", 3000, std::move(finish)); });
    BOOST_TEST((!r && r.error() == -EINVAL));
}

BOOST_AUTO_TEST_CASE(small_blocks_on_a_small_block_drive) {
    auto store = init("Drive512");
    auto b = create(*store, metadata(3, 4 * mib, 512));
    BOOST_REQUIRE(b.has_value());
    auto e = engine(std::move(*b));
    auto data = pattern(3 * 512, 9);
    BOOST_TEST(io(*e, blk::IoType::write, 77, data) == blk::IoStatus::ok);
    Bytes back(data.size());
    BOOST_TEST(io(*e, blk::IoType::read, 77, back) == blk::IoStatus::ok);
    BOOST_TEST(back == data);
    e.reset();
    BOOST_TEST(erase(*store, 3).has_value());
    BOOST_TEST(unload(std::move(store)) == 0);
}
