// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// VirtioController (oar/blk/spdk/virtio_controller.hpp): the storage VM's
// virtio-blk option as the relay's tenant would drive it, with no VMM.
// The endpoint listens on a UNIX socket in place of vsock (sandboxes have
// no vsock loopback), with the doorbell page and memory windows as in the
// storage VM. The test is the guest's virtio driver: it maps a window as
// guest RAM, brings the device up through BAR4's common configuration
// over vfio-user region writes, and puts requests on a split ring that
// SPDK polls. The checks: BAR4's device memory is the doorbell page, the
// capacity is the AK bdev's, data written comes back through the AK bdev,
// a read-only attachment offers VIRTIO_BLK_F_RO and fails writes, only
// the record's windows map, and teardown unmaps them.

#define BOOST_TEST_MODULE virtio_controller_test
#include <boost/test/unit_test.hpp>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/storage_vm_endpoints.hpp"
#include "oar/blk/spdk/virtio_controller.hpp"
#include "oar/blk/volume_engine.hpp"
#include "proto/storage_vm_layout.hpp"
#include "spdk_test_app.hpp"
#include "vfio_user_client.hpp"

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
namespace fs = std::filesystem;
namespace vfu = ak::test::vfu;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t bs = 4096;
constexpr std::uint64_t blocks = 64;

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
    std::vector<std::byte> data;
    std::atomic<int> writes{0};
};

struct Global {
    std::unique_ptr<ak::test::SpdkApp> app{std::make_unique<ak::test::SpdkApp>()};
    std::unique_ptr<blk::BackendWorker> worker{blk::BackendWorker::create()};
    Global() = default;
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

// virtio 1.x PCI layout as SPDK's vfu_virtio places it in BAR4.
constexpr std::uint32_t bar4 = VFU_PCI_DEV_BAR4_REGION_IDX;
constexpr std::uint64_t common = 0x0;
constexpr std::uint64_t device_cfg = 0x2000;
// common configuration (virtio 1.2, 4.1.4.3)
constexpr std::uint64_t device_feature_select = common + 0x00;
constexpr std::uint64_t device_feature = common + 0x04;
constexpr std::uint64_t driver_feature_select = common + 0x08;
constexpr std::uint64_t driver_feature = common + 0x0C;
constexpr std::uint64_t device_status = common + 0x14;
constexpr std::uint64_t queue_select = common + 0x16;
constexpr std::uint64_t queue_size = common + 0x18;
constexpr std::uint64_t queue_enable = common + 0x1C;
constexpr std::uint64_t queue_desc = common + 0x20;
constexpr std::uint64_t queue_driver = common + 0x28;
constexpr std::uint64_t queue_device = common + 0x30;
constexpr std::uint8_t status_acknowledge = 1;
constexpr std::uint8_t status_driver = 2;
constexpr std::uint8_t status_driver_ok = 4;
constexpr std::uint8_t status_features_ok = 8;
constexpr std::uint32_t blk_f_ro = 5;
constexpr std::uint32_t f_version_1 = 32;
constexpr std::uint32_t t_in = 0;
constexpr std::uint32_t t_out = 1;
constexpr std::uint8_t s_ok = 0;
constexpr std::uint16_t desc_next = 1;
constexpr std::uint16_t desc_write = 2;

// The guest's RAM: window 1, at IOVA ram_iova.
constexpr std::uint64_t ram_iova = 0x40000000;
constexpr std::size_t window_size = std::size_t{4} << 20U;
constexpr std::uint16_t ring_size = 16;
constexpr std::size_t desc_at = 0x0000;
constexpr std::size_t avail_at = 0x1000;
constexpr std::size_t used_at = 0x2000;
constexpr std::size_t header_at = 0x3000;
constexpr std::size_t status_at = 0x3100;
constexpr std::size_t data_at = 0x4000;

auto make_file(const fs::path& p, std::size_t size) -> void {
    fs::create_directories(p.parent_path());
    std::ofstream{p}.close();
    fs::resize_file(p, size);
}

template<typename T> auto bytes_of(const T& v) -> std::vector<std::byte> {
    std::vector<std::byte> out(sizeof(T));
    std::memcpy(out.data(), &v, sizeof(T));
    return out;
}

// A guest of one virtio-blk function: its RAM, its vfio-user connection
// and one split ring.
class Guest {
public:
    Guest(const fs::path& socket, const fs::path& ram_file)
        : _client{vfu::Client::unix(socket.native())} {
        const int fd = ::open(ram_file.c_str(), O_RDWR | O_CLOEXEC);
        BOOST_TEST_REQUIRE(fd >= 0);
        void* p = ::mmap(nullptr, window_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        ::close(fd);
        BOOST_TEST_REQUIRE(p != MAP_FAILED);
        _ram = std::span{static_cast<std::byte*>(p), window_size};
        _client->send_version();
        BOOST_TEST_REQUIRE(!_client->recv().is_error);
    }
    Guest(const Guest&) = delete;
    auto operator=(const Guest&) -> Guest& = delete;
    Guest(Guest&&) = delete;
    auto operator=(Guest&&) -> Guest& = delete;
    ~Guest() { ::munmap(_ram.data(), _ram.size()); }

    auto client() -> vfu::Client& { return *_client; }

    auto map(std::uint32_t window) -> bool {
        _client->send(VFIO_USER_DMA_MAP,
                      vfu::dma_map_body(
                          {.addr = ram_iova, .size = window_size, .offset = 0, .window = window}));
        return !_client->recv().is_error;
    }

    auto write(std::uint64_t offset, std::span<const std::byte> data) -> bool {
        std::vector<std::byte> body(16 + data.size());
        const auto count = static_cast<std::uint32_t>(data.size());
        std::memcpy(body.data(), &offset, 8);
        std::memcpy(body.data() + 8, &bar4, 4);
        std::memcpy(body.data() + 12, &count, 4);
        std::ranges::copy(data, body.begin() + 16);
        _client->send(VFIO_USER_REGION_WRITE, body);
        return !_client->recv().is_error;
    }
    template<typename T> auto write_as(std::uint64_t offset, T v) -> bool {
        return write(offset, bytes_of(v));
    }
    // A 64-bit common configuration field, as drivers write it: low then
    // high half (the device takes at most 4 bytes at a time there).
    auto write_u64(std::uint64_t offset, std::uint64_t v) -> bool {
        return write_as<std::uint32_t>(offset, static_cast<std::uint32_t>(v)) &&
               write_as<std::uint32_t>(offset + 4, static_cast<std::uint32_t>(v >> 32U));
    }
    template<typename T> auto read_as(std::uint64_t offset) -> T {
        std::vector<std::byte> body(16);
        const auto count = static_cast<std::uint32_t>(sizeof(T));
        std::memcpy(body.data(), &offset, 8);
        std::memcpy(body.data() + 8, &bar4, 4);
        std::memcpy(body.data() + 12, &count, 4);
        _client->send(VFIO_USER_REGION_READ, body);
        const auto r = _client->recv();
        BOOST_TEST_REQUIRE(!r.is_error);
        BOOST_TEST_REQUIRE(r.body.size() == 16 + sizeof(T));
        T v{};
        std::memcpy(&v, r.body.data() + 16, sizeof(T));
        return v;
    }

    auto device_features() -> std::uint64_t {
        BOOST_TEST_REQUIRE(write_as<std::uint32_t>(device_feature_select, 0));
        const auto lo = read_as<std::uint32_t>(device_feature);
        BOOST_TEST_REQUIRE(write_as<std::uint32_t>(device_feature_select, 1));
        const auto hi = read_as<std::uint32_t>(device_feature);
        return (std::uint64_t{hi} << 32U) | lo;
    }

    // Reset, negotiate VERSION_1 (and RO when offered), queue 0, DRIVER_OK.
    auto bring_up() -> void {
        BOOST_TEST_REQUIRE(write_as<std::uint8_t>(device_status, 0));
        BOOST_TEST_REQUIRE(
            write_as<std::uint8_t>(device_status, status_acknowledge | status_driver));
        const auto offered = device_features();
        BOOST_TEST_REQUIRE(((offered >> f_version_1) & 1U) == 1U);
        const std::uint64_t want =
            (std::uint64_t{1} << f_version_1) | (offered & (std::uint64_t{1} << blk_f_ro));
        BOOST_TEST_REQUIRE(write_as<std::uint32_t>(driver_feature_select, 0));
        BOOST_TEST_REQUIRE(
            write_as<std::uint32_t>(driver_feature, static_cast<std::uint32_t>(want)));
        BOOST_TEST_REQUIRE(write_as<std::uint32_t>(driver_feature_select, 1));
        BOOST_TEST_REQUIRE(
            write_as<std::uint32_t>(driver_feature, static_cast<std::uint32_t>(want >> 32U)));
        const std::uint8_t s = status_acknowledge | status_driver | status_features_ok;
        BOOST_TEST_REQUIRE(write_as<std::uint8_t>(device_status, s));
        BOOST_TEST_REQUIRE((read_as<std::uint8_t>(device_status) & status_features_ok) != 0);

        BOOST_TEST_REQUIRE(write_as<std::uint16_t>(queue_select, 0));
        BOOST_TEST_REQUIRE(read_as<std::uint16_t>(queue_size) >= ring_size);
        BOOST_TEST_REQUIRE(write_as<std::uint16_t>(queue_size, ring_size));
        BOOST_TEST_REQUIRE(write_u64(queue_desc, ram_iova + desc_at));
        BOOST_TEST_REQUIRE(write_u64(queue_driver, ram_iova + avail_at));
        BOOST_TEST_REQUIRE(write_u64(queue_device, ram_iova + used_at));
        BOOST_TEST_REQUIRE(write_as<std::uint16_t>(queue_enable, 1));
        BOOST_TEST_REQUIRE(write_as<std::uint8_t>(device_status, s | status_driver_ok));
    }

    // One request of `type` at `sector` moving `data` (out: from it, in:
    // into it): its status byte, or nullopt if SPDK never completed it.
    auto request(std::uint32_t type, std::uint64_t sector, std::span<std::byte> data)
        -> std::optional<std::uint8_t> {
        struct Header {
            std::uint32_t type;
            std::uint32_t reserved;
            std::uint64_t sector;
        } header{.type = type, .reserved = 0, .sector = sector};
        std::memcpy(&_ram[header_at], &header, sizeof(header));
        _ram[status_at] = std::byte{0xff};
        if (type == t_out) {
            std::ranges::copy(data, _ram.begin() + data_at);
        }
        put_desc(0, header_at, sizeof(header), desc_next, 1);
        put_desc(1, data_at, static_cast<std::uint32_t>(data.size()),
                 static_cast<std::uint16_t>(desc_next | (type == t_in ? desc_write : 0)), 2);
        put_desc(2, status_at, 1, desc_write, 0);
        // avail: flags, idx, ring[]
        const std::uint16_t slot = _avail_idx % ring_size;
        std::memcpy(&_ram[avail_at + 4 + 2 * slot], &zero16, 2);
        ++_avail_idx;
        std::atomic_thread_fence(std::memory_order_release);
        std::memcpy(&_ram[avail_at + 2], &_avail_idx, 2);
        // SPDK polls the ring: wait for used idx to move.
        const auto until = std::chrono::steady_clock::now() + 5s;
        while (std::chrono::steady_clock::now() < until) {
            std::uint16_t used = 0;
            std::atomic_thread_fence(std::memory_order_acquire);
            std::memcpy(&used, &_ram[used_at + 2], 2);
            if (used == _avail_idx) {
                if (type == t_in) {
                    std::copy_n(_ram.begin() + data_at, data.size(), data.begin());
                }
                return std::to_integer<std::uint8_t>(_ram[status_at]);
            }
            std::this_thread::sleep_for(1ms);
        }
        return std::nullopt;
    }

private:
    static constexpr std::uint16_t zero16 = 0;

    auto put_desc(std::uint16_t i, std::size_t at, std::uint32_t len, std::uint16_t flags,
                  std::uint16_t next) -> void {
        const std::uint64_t addr = ram_iova + at;
        std::byte* d = &_ram[desc_at + 16U * i];
        std::memcpy(d, &addr, 8);
        std::memcpy(d + 8, &len, 4);
        std::memcpy(d + 12, &flags, 2);
        std::memcpy(d + 14, &next, 2);
    }

    std::unique_ptr<vfu::Client> _client;
    std::span<std::byte> _ram;
    std::uint16_t _avail_idx{0};
};

// One storage VM's endpoints over files, as StorageVmEndpoints sees them
// in sysfs: function 1's doorbell page, windows 1 and 2, and a volume.
struct Harness {
    fs::path root{fs::temp_directory_path() / ("ak-virtio-" + std::to_string(::getpid()))};
    std::unique_ptr<sb::StorageVmEndpoints> endpoints;
    std::string bdev{"ak-virtio-vol"};
    MemoryBackend* backend{nullptr};
    std::unique_ptr<sb::VirtioController> controller;

    explicit Harness(bool read_only) {
        fs::remove_all(root);
        endpoints = sb::StorageVmEndpoints::create({.pci_root = root / "pci",
                                                    .notify_fd = -1,
                                                    .vsock = false,
                                                    .socket_dir = root / "sock",
                                                    .log = {}});
        BOOST_TEST_REQUIRE(endpoints != nullptr);
        make_file(endpoints->doorbell_path(1), ak::proto::storage_vm_doorbell_size);
        make_file(endpoints->records_path(), ak::proto::storage_vm_record_table_size);
        make_file(endpoints->window_path(1), window_size);
        make_file(endpoints->window_path(2), window_size);
        const std::vector<std::uint32_t> windows{1};
        const auto record = ak::proto::encode_window_record(windows);
        std::ofstream db{endpoints->records_path(),
                         std::ios::binary | std::ios::in | std::ios::out};
        db.seekp(static_cast<std::streamoff>(ak::proto::storage_vm_record_offset(1)));
        db.write(reinterpret_cast<const char*>(record.data()),
                 static_cast<std::streamsize>(record.size()));
        db.close();

        auto mem = std::make_unique<MemoryBackend>(blocks * bs);
        backend = mem.get();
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
                key[i] = static_cast<std::byte>(i + 7);
            }
            made = (*r)->engine().deliver_key(blk::XtsKey{key}).has_value();
        });
        BOOST_TEST_REQUIRE(made);
        auto params = endpoints->virtio_listen(1);
        params.bdev_name = bdev;
        std::optional<std::expected<std::unique_ptr<sb::VirtioController>, int>> c;
        app().run([&] { c = sb::VirtioController::create(params); });
        BOOST_TEST_REQUIRE(c->has_value());
        controller = std::move(**c);
    }
    Harness(const Harness&) = delete;
    auto operator=(const Harness&) -> Harness& = delete;
    Harness(Harness&&) = delete;
    auto operator=(Harness&&) -> Harness& = delete;
    ~Harness() {
        destroy();
        static_cast<void>(app().await<int>([this](std::move_only_function<void(int)> finish) {
            sb::AkBdev::destroy(bdev, std::move(finish));
        }));
        endpoints.reset();
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    auto destroy() -> void {
        if (!controller) {
            return;
        }
        static_cast<void>(app().await<bool>([this](std::move_only_function<void(bool)> finish) {
            sb::VirtioController::destroy(std::move(controller),
                                          [f = std::move(finish)]() mutable { f(true); });
        }));
        endpoints->release(1);
    }

    [[nodiscard]] auto socket() const -> fs::path { return root / "sock" / "virtio" / "fn-1"; }
};

auto pattern(std::size_t n, unsigned seed) -> std::vector<std::byte> {
    std::vector<std::byte> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<std::byte>((i * 7 + seed) % 253U);
    }
    return out;
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(GlobalFixture);

BOOST_AUTO_TEST_CASE(virtio_listen_names_the_functions_endpoint) {
    BOOST_TEST_REQUIRE(app().ok());
    const auto root = fs::temp_directory_path() / ("ak-virtio-l-" + std::to_string(::getpid()));
    auto e = sb::StorageVmEndpoints::create({.pci_root = root, .notify_fd = 9});
    BOOST_TEST_REQUIRE(e != nullptr);
    const auto p = e->virtio_listen(5);
    BOOST_TEST(p.name == "fn-5");
    BOOST_TEST(p.vsock_port == ak::proto::storage_vm_controller_port(5));
    BOOST_TEST(p.bar4_file == e->doorbell_path(5).native());
    BOOST_TEST(p.dma_windows);
    BOOST_TEST(p.notify_fd == 9);
    BOOST_TEST(p.notify_controller == 5U);
}

BOOST_AUTO_TEST_CASE(a_guest_reads_back_what_it_wrote) {
    BOOST_TEST_REQUIRE(app().ok());
    Harness h{false};
    BOOST_TEST_REQUIRE(fs::exists(h.socket()));
    Guest guest{h.socket(), h.endpoints->window_path(1)};

    // BAR4's device memory is function 1's doorbell page: SPDK made no file.
    {
        std::vector<std::byte> req(sizeof(vfio_region_info) + 256);
        vfio_region_info info{};
        info.argsz = static_cast<std::uint32_t>(req.size());
        info.index = bar4;
        std::memcpy(req.data(), &info, sizeof(info));
        guest.client().send(VFIO_USER_DEVICE_GET_REGION_INFO, req);
        const auto r = guest.client().recv();
        BOOST_TEST_REQUIRE(!r.is_error);
        vfio_region_info got{};
        std::memcpy(&got, r.body.data(), sizeof(got));
        BOOST_TEST((got.flags & VFIO_REGION_INFO_FLAG_MMAP) != 0U);
        struct stat st{};
        BOOST_TEST_REQUIRE(::stat(h.endpoints->doorbell_path(1).c_str(), &st) == 0);
        BOOST_TEST_REQUIRE(r.files.size() == 1U);
        BOOST_TEST(r.files[0].first == st.st_dev);
        BOOST_TEST(r.files[0].second == st.st_ino);
    }
    BOOST_TEST(!fs::exists(h.root / "sock" / "virtio" / "fn-1_bar4"));

    // Only the record's window maps.
    BOOST_TEST(!guest.map(2));
    BOOST_TEST_REQUIRE(guest.map(1));
    BOOST_TEST((h.endpoints->windows_of(1) == std::vector<std::uint32_t>{1}));

    BOOST_TEST((guest.device_features() & (std::uint64_t{1} << blk_f_ro)) == 0U);
    // A wrongly sized access is refused, and the device lives on (SPDK
    // patch 0008: it used to overflow a 4-byte value).
    BOOST_TEST(!guest.write_as<std::uint64_t>(queue_desc, ram_iova));
    BOOST_TEST(!guest.write(0x3000, bytes_of(std::uint32_t{0})));  // notifications are mmap only
    // capacity, in 512-byte sectors
    BOOST_TEST(guest.read_as<std::uint64_t>(device_cfg) == blocks * bs / 512U);
    guest.bring_up();

    auto out = pattern(bs, 3);
    const auto wrote = guest.request(t_out, 8, out);  // block 1
    BOOST_TEST_REQUIRE(wrote.has_value());
    BOOST_TEST(*wrote == s_ok);
    BOOST_TEST(h.backend->writes.load() >= 1);
    // At rest it is the AK bdev's ciphertext, not the guest's bytes.
    BOOST_TEST(!std::ranges::equal(std::span{h.backend->data}.subspan(bs, bs), out));
    std::vector<std::byte> in(bs);
    const auto read = guest.request(t_in, 8, in);
    BOOST_TEST_REQUIRE(read.has_value());
    BOOST_TEST(*read == s_ok);
    BOOST_TEST(in == out);

    // Teardown unmaps the windows.
    h.destroy();
    BOOST_TEST(h.endpoints->windows_of(1).empty());
    BOOST_TEST(h.endpoints->stats().windows_mapped == 0U);
}

BOOST_AUTO_TEST_CASE(a_read_only_attachment_offers_ro_and_fails_writes) {
    BOOST_TEST_REQUIRE(app().ok());
    Harness h{true};
    Guest guest{h.socket(), h.endpoints->window_path(1)};
    BOOST_TEST_REQUIRE(guest.map(1));
    BOOST_TEST((guest.device_features() & (std::uint64_t{1} << blk_f_ro)) != 0U);
    guest.bring_up();
    auto out = pattern(bs, 5);
    const auto wrote = guest.request(t_out, 0, out);
    BOOST_TEST_REQUIRE(wrote.has_value());
    BOOST_TEST(*wrote != s_ok);
    BOOST_TEST(h.backend->writes.load() == 0);
    std::vector<std::byte> in(bs);
    const auto read = guest.request(t_in, 0, in);
    BOOST_TEST_REQUIRE(read.has_value());
    BOOST_TEST(*read == s_ok);
}

BOOST_AUTO_TEST_CASE(a_missing_bdev_is_refused) {
    BOOST_TEST_REQUIRE(app().ok());
    std::optional<std::expected<std::unique_ptr<sb::VirtioController>, int>> c;
    app().run([&] { c = sb::VirtioController::create({.name = "fn-9", .bdev_name = "nope"}); });
    BOOST_TEST(!c->has_value());
    app().run([&] { c = sb::VirtioController::create({.name = "", .bdev_name = "x"}); });
    BOOST_TEST(!c->has_value());
}
