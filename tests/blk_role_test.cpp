// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/oar-blk-data-plane/ Requirement 3 (task 6): the storage role
// behind helm's sideband. Volume files, prepare/deliver/clean on a
// function whose transport swaps between a placeholder and the attached
// volume, the attach-window wait for the key, rewrap and delete, and the
// whole path from helm's KeyStore through OarLink to guest I/O.

#define BOOST_TEST_MODULE blk_role_test
#include <boost/test/unit_test.hpp>

#include <poll.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "common/wire.hpp"
#include "helm/key_store.hpp"
#include "helm/oar_link.hpp"
#include "helm/secure_element.hpp"
#include "helm/sideband_binding.hpp"
#include "helm/volume_key_seal.hpp"
#include "hold/server/node.hpp"
#include "hold/store/file_layer.hpp"
#include "oar/blk/blk_role.hpp"
#include "oar/blk/file_backend.hpp"
#include "objstore/image_manifest.hpp"
#include "oar/blk/image_pack.hpp"
#include "proto/replica_config.hpp"
#include "proto/volume_layout.hpp"
#include "proto/server_identity.hpp"
#include "hold_test_support.hpp"
#include "image_test_support.hpp"
#include "test_support.hpp"
#include "tls/role_identity.hpp"
#include "tls_test_support.hpp"
#include "virtio_driver_support.hpp"

// Boost.Test's customization point for types it cannot print itself.
namespace std {  // NOLINT(cert-dcl58-cpp): boost_test_print_type is found by ADL
auto boost_test_print_type(std::ostream& os, std::byte b) -> std::ostream& {
    return os << "0x" << std::hex << std::to_integer<unsigned>(b) << std::dec;
}
}  // namespace std

namespace blk = ak::oar::blk;
namespace objstore = ak::objstore;
namespace oar = ak::helm::oar;
namespace vio = ak::oar::virtio;
using ak::test::Buffer;
using ak::test::GuestRam;
using ak::test::RecordingInterrupts;
using ak::test::unit_timeout_seconds;
using ak::test::VirtioDriver;
using blk::RequestType;
using blk::Status;

namespace {

constexpr std::uint64_t vm_one = 0x101;
constexpr std::uint64_t vm_two = 0x102;
constexpr std::uint64_t vol_one = 0x201;
constexpr std::uint64_t vol_two = 0x202;
constexpr std::uint64_t volume_sectors = 256;  // 128 KiB
constexpr std::uint32_t test_seg_max = 4;
constexpr std::uint32_t test_max_transfer = 16 * 1024;
constexpr std::size_t function_count = 2;
constexpr oar::FunctionNumber fn0 = 0;
constexpr oar::FunctionNumber fn1 = 1;
constexpr std::uint16_t queue0 = 0;
constexpr std::size_t half_key = blk::xts_key_size / 2;
constexpr std::uint8_t data_key_base = 0x11;
constexpr std::uint8_t tweak_key_base = 0x91;
constexpr std::byte status_canary{0xAA};
constexpr std::uint8_t wrapped_fill = 0x5C;
constexpr std::uint8_t rewrapped_fill = 0x6D;
constexpr std::size_t wrapped_size = 95;
constexpr std::uint64_t marker_sector = 12;
constexpr std::uint64_t far_sector = 200;
constexpr auto serve_poll = std::chrono::milliseconds{5};
constexpr auto link_timeout = std::chrono::seconds{5};
constexpr ak::helm::LinkAddress helm_side{
    .local_addr = 0x08, .peer_addr = 0x12, .local_eid = 8, .peer_eid = 18};

auto test_key() -> std::array<std::byte, blk::xts_key_size> {
    std::array<std::byte, blk::xts_key_size> k{};
    for (std::size_t i = 0; i < half_key; ++i) {
        k[i] = static_cast<std::byte>(data_key_base + i);
        k[half_key + i] = static_cast<std::byte>(tweak_key_base + i);
    }
    return k;
}

// A recognisable guest pattern, one sector long.
auto marker() -> std::vector<std::byte> {
    std::vector<std::byte> out(blk::sector_size);
    constexpr std::string_view text = "antikythera-plaintext-marker:";
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::byte>(text[i % text.size()]);
    }
    return out;
}

auto file_bytes(const std::filesystem::path& p) -> std::vector<std::byte> {
    std::ifstream in{p, std::ios::binary};
    const std::vector<char> raw{std::istreambuf_iterator<char>{in},
                                std::istreambuf_iterator<char>{}};
    std::vector<std::byte> out(raw.size());
    std::ranges::transform(raw, out.begin(), [](char c) { return static_cast<std::byte>(c); });
    return out;
}

auto contains(std::span<const std::byte> hay, std::span<const std::byte> needle) -> bool {
    return !std::ranges::search(hay, needle).empty();
}

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "ak-blkrole-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { std::filesystem::remove_all(path); }
};

// A transport that records what it serves; flr() is the VMM's open (or the
// L1 host's reset) arriving through it.
class FakeTransport final : public blk::FunctionTransport {
public:
    explicit FakeTransport(GuestRam& ram) : _ram{&ram} {}

    [[nodiscard]] auto memory() -> const vio::GuestMemory& override { return _ram->memory(); }
    [[nodiscard]] auto interrupts() -> vio::InterruptSink& override { return _irq; }
    [[nodiscard]] auto serve(vio::PciFunction& function, std::function<void()> on_flr)
        -> std::expected<void, std::string> override {
        if (fail) {
            return std::unexpected("refused");
        }
        _served = &function;
        _on_flr = std::move(on_flr);
        ++serves;
        return {};
    }

    auto flr() -> void { _on_flr(); }
    [[nodiscard]] auto served() const -> vio::PciFunction* { return _served; }

    bool fail{false};
    unsigned serves{0};

private:
    GuestRam* _ram;
    RecordingInterrupts _irq;
    vio::PciFunction* _served{nullptr};
    std::function<void()> _on_flr;
};

// A guest driver for whatever function a transport serves right now.
// With `role`, a read that parks (an image volume's miss) is waited for
// the way the role's event loop would: sleep on the wake descriptors,
// then poll.
class Guest {
public:
    Guest(GuestRam& ram, vio::PciFunction& fn, blk::BlkRole* role = nullptr)
        : _ram{&ram}, _driver{ram, fn}, _role{role} {}

    // The guest's driver lets go of the device (device_status = 0), as
    // Linux does when the PCI device is removed.
    auto release() -> bool {
        return _driver.common_write(vio::common_cfg::device_status, ak::test::width8, 0)
            .has_value();
    }

    auto up() -> bool {
        namespace cc = vio::common_cfg;
        std::uint64_t f = 0;
        for (std::uint32_t word = 0; word < 2; ++word) {
            if (!_driver.common_write(cc::device_feature_select, ak::test::width32, word)) {
                return false;
            }
            f |= _driver.common_read(cc::device_feature, ak::test::width32).value_or(0)
                 << (32U * word);
        }
        return _driver.bring_up(f, {queue0});
    }

    // Posts and notifies one request; returns its id.
    auto post(RequestType type, std::uint64_t sector, std::span<const std::byte> out = {},
              std::uint32_t in_len = 0) -> std::size_t {
        std::vector<Buffer> bufs{{.len = blk::header_size, .writable = false}};
        if (!out.empty()) {
            bufs.push_back({.len = static_cast<std::uint32_t>(out.size()), .writable = false});
        }
        if (in_len != 0) {
            bufs.push_back({.len = in_len, .writable = true});
        }
        bufs.push_back({.len = blk::status_size, .writable = true});
        std::vector<vio::Gpa> gpas;
        _driver.post(queue0, bufs, &gpas);
        std::vector<std::byte> hdr;
        ak::wire::Writer w{hdr};
        w.le32(static_cast<std::uint32_t>(type));
        w.le32(0);
        w.le64(sector);
        _ram->put_bytes(gpas[0], hdr);
        if (!out.empty()) {
            _ram->put_bytes(gpas[1], out);
        }
        _ram->put<std::byte>(gpas.back(), status_canary);
        _requests.push_back({.data = in_len != 0 ? gpas[gpas.size() - 2] : 0,
                             .len = in_len,
                             .status = gpas.back()});
        BOOST_REQUIRE(_driver.notify(queue0));
        return _requests.size() - 1;
    }

    // By the status byte, since requests may complete out of order.
    [[nodiscard]] auto completed(std::size_t id) const -> bool {
        return _ram->get<std::byte>(_requests.at(id).status) != status_canary;
    }
    [[nodiscard]] auto status(std::size_t id) const -> Status {
        return static_cast<Status>(_ram->get<std::byte>(_requests.at(id).status));
    }
    [[nodiscard]] auto data(std::size_t id) const -> std::vector<std::byte> {
        return _ram->bytes(_requests.at(id).data, _requests.at(id).len);
    }
    // Runs the role until request `id` completes or about five seconds pass.
    auto wait(std::size_t id) -> bool {
        settle(id);
        return completed(id);
    }

    auto write(std::uint64_t sector, std::span<const std::byte> d) -> Status {
        return status(post(RequestType::out, sector, d));
    }
    auto read(std::uint64_t sector) -> std::vector<std::byte> {
        const auto id = post(RequestType::in, sector, {}, blk::sector_size);
        settle(id);
        BOOST_REQUIRE(completed(id));
        BOOST_REQUIRE(status(id) == Status::ok);
        return data(id);
    }
    auto serial() -> std::string {
        const auto id = post(RequestType::get_id, 0, {}, blk::id_bytes);
        const auto raw = data(id);
        std::string s;
        for (const auto b : raw) {
            if (b == std::byte{0}) {
                break;
            }
            s.push_back(static_cast<char>(b));
        }
        return s;
    }

private:
    struct Request {
        vio::Gpa data;
        std::uint32_t len;
        vio::Gpa status;
    };

    auto settle(std::size_t id) -> void {
        constexpr int wake_wait_ms = 50;
        constexpr int max_wakes = 100;
        for (int i = 0; _role != nullptr && i < max_wakes && !completed(id); ++i) {
            std::vector<pollfd> fds;
            for (const int fd : _role->wake_fds()) {
                fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
            }
            static_cast<void>(::poll(fds.data(), fds.size(), wake_wait_ms));
            static_cast<void>(_role->poll());
        }
    }

    GuestRam* _ram;
    VirtioDriver _driver;
    blk::BlkRole* _role;
    std::vector<Request> _requests;
};

// An object store in memory, for image volumes.
using ak::test::MemoryStore;

constexpr std::uint16_t image_store_id = 4;
constexpr std::string_view image_prefix = "images";

// Network volumes (block-volume-service task 12): the shared hold
// fixture (hold_test_support.hpp) for vol_one.
using ak::test::compute_id;
using ak::test::controller_key;
using ak::test::good_sig;
using ak::test::hold_id;
using ak::test::net_attachment;
using ak::test::server_san;
constexpr ak::test::NetVolume net_volume{
    .volume_id = vol_one, .capacity_blocks = volume_sectors, .block_size = blk::sector_size};

auto net_config(std::uint64_t server, std::uint16_t port, std::uint64_t epoch = 1,
                ak::proto::AttachMode mode = ak::proto::AttachMode::rw)
    -> ak::proto::ReplicaConfig {
    return ak::test::net_config(net_volume, server, port, epoch, mode);
}

using ak::test::compute_tls;
using ak::test::frame_of;

// A hold primary for vol_one on 127.0.0.1.
class Hold : public ak::test::TestHold {
public:
    explicit Hold(ak::test::TestCa& ca,
                  std::optional<ak::proto::VolumeSource> source = std::nullopt)
        : TestHold{ca, net_volume, std::move(source)} {}
};

// A role over two fake transports and a fresh volume directory; with
// `images`, also an image store (in memory) and a chunk cache.
struct Rig {
    TempDir dir;
    GuestRam ram0;
    GuestRam ram1;
    FakeTransport t0{ram0};
    FakeTransport t1{ram1};
    MemoryStore store;
    std::unique_ptr<objstore::ChunkCache> cache;
    std::unique_ptr<objstore::Fetcher> fetcher;
    std::uint64_t network_server{compute_id};
    // A stand-in for Ed25519: every signature byte good_sig, the known key.
    std::function<bool(std::span<const std::byte>, std::span<const std::byte, 64>, std::uint16_t)>
        verify = [](std::span<const std::byte> /*msg*/, std::span<const std::byte, 64> sig,
                    std::uint16_t key) {
            return key == controller_key &&
                   std::ranges::all_of(sig, [](std::byte b) { return b == good_sig; });
        };
    std::optional<ak::tls::Config> storage_tls;
    // The role's clock, which tests move by hand.
    blk::RoleConfig::Clock::time_point now{std::chrono::hours{1}};
    std::unique_ptr<blk::BlkRole> role;

    explicit Rig(bool images = false, std::optional<ak::tls::Config> tls = std::nullopt,
                 bool keys = true)
        : storage_tls{std::move(tls)} {
        if (!keys) {
            verify = nullptr;
        }
        std::map<std::uint16_t, blk::ImageStore> stores;
        if (images) {
            auto c = objstore::ChunkCache::create(dir.path, std::uint64_t{16} << 20U);
            BOOST_REQUIRE(c.has_value());
            cache = std::move(*c);
            fetcher = objstore::Fetcher::create(store, {.workers = 2,
                                                        .deadline = std::chrono::milliseconds{2000},
                                                        .attempts = 2,
                                                        .backoff = std::chrono::milliseconds{1},
                                                        .max_queued_prefetch = 8});
            stores[image_store_id] = {
                .store = &store, .fetcher = fetcher.get(), .prefix = std::string{image_prefix}};
        }
        auto r = blk::BlkRole::create({.volume_dir = dir.path,
                                       .num_queues = 1,
                                       .queue_size = ak::test::test_queue_size,
                                       .seg_max = test_seg_max,
                                       .max_transfer_bytes = test_max_transfer,
                                       .budget = ak::test::test_queue_size,
                                       .image_stores = std::move(stores),
                                       .image_cache = cache.get(),
                                       .overlay_dir = {},
                                       .overlay_limit_bytes = 0,
                                       .max_readahead_chunks = 8,
                                       .image_max_in_flight = 4,
                                       .manifest_deadline = std::chrono::milliseconds{1000},
                                       .server_id = network_server,
                                       .verify_config = verify,
                                       .storage_tls = storage_tls,
                                       .initiator = {},
                                       .khold_initiator = {},
                                       .max_trim_bytes = std::uint32_t{16} << 20U,
                                       .clock = [this] { return now; }},
                                      {&t0, &t1});
        BOOST_REQUIRE(r);
        role = std::move(*r);
    }

    // Packs `raw` and publishes it to the store; the image name.
    auto publish(const std::vector<std::byte>& raw,
                 std::optional<blk::XtsKey> image_key = std::nullopt) -> oar::ImageName {
        return ak::test::publish_image(store, image_prefix, raw, blk::sector_size, image_key);
    }

    auto create_image(std::uint64_t volume, std::uint64_t owner, const oar::ImageName& name,
                      std::uint16_t store_id = image_store_id) -> oar::Status {
        return role->create_volume({.volume_id = volume,
                                    .owner_vm = owner,
                                    .capacity_sectors = volume_sectors,
                                    .block_size = blk::sector_size,
                                    .wrapped_key = {},
                                    .image_store = store_id,
                                    .image_name = name});
    }

    auto create(std::uint64_t volume, std::uint64_t owner, std::uint8_t fill = wrapped_fill)
        -> oar::Status {
        const std::vector<std::byte> wrapped(wrapped_size, std::byte{fill});
        return role->create_volume({.volume_id = volume,
                                    .owner_vm = owner,
                                    .capacity_sectors = volume_sectors,
                                    .block_size = blk::sector_size,
                                    .wrapped_key = wrapped,
                                    .image_store = 0,
                                    .image_name = {}});
    }
    auto prepare(oar::FunctionNumber fn, std::uint64_t vm, std::uint64_t volume) -> oar::Status {
        return role->prepare_function({.fn = fn,
                                       .type = ak::helm::FunctionType::blk_fn,
                                       .vm_id = vm,
                                       .config = oar::BlkConfig{.volume_id = volume}});
    }
    auto deliver(oar::FunctionNumber fn, std::uint64_t volume,
                 std::optional<blk::XtsKey> image_key = std::nullopt) -> oar::Status {
        const auto key = test_key();
        return role->deliver_key(
            {.fn = fn, .volume_id = volume, .key = key, .image_key = image_key});
    }
    auto clean(oar::FunctionNumber fn) -> oar::Status {
        return role->clean_function(
            {.fn = fn, .action = ak::helm::CleaningAction::drop_volume_key});
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(blk_role, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(inventory_and_placeholders) {
    Rig rig;
    auto inv = rig.role->function_inventory();
    BOOST_REQUIRE(inv.has_value());
    BOOST_TEST((inv->role == oar::Role::blk));
    BOOST_REQUIRE(inv->functions.size() == function_count);
    BOOST_TEST(inv->functions[1].fn == fn1);
    BOOST_TEST((inv->functions[1].type == ak::helm::FunctionType::blk_fn));
    // Each transport serves a placeholder from the start: a disk with no
    // key, whose I/O reaches nothing.
    BOOST_REQUIRE(rig.t0.served() != nullptr);
    BOOST_TEST(!rig.role->attached(fn0).has_value());
    BOOST_TEST(rig.role->function(fn0) == nullptr);
    Guest g{rig.ram0, *rig.t0.served()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST((g.write(0, marker()) == Status::ioerr));
    BOOST_TEST(g.serial() == "akv-none");

    BOOST_TEST(rig.role->health().has_value());
    BOOST_TEST((rig.role->map_update({}) == oar::Status::unsupported));
    BOOST_TEST(blk::volume_serial(vol_one) == "akv-0000000000000201");
}

BOOST_AUTO_TEST_CASE(create_writes_the_wrapped_key_and_never_overwrites) {
    Rig rig;
    BOOST_TEST((rig.create(vol_one, vm_one) == oar::Status::ok));
    const auto path = rig.role->volume_path(vol_one);
    BOOST_TEST(path.filename() == "vol-0000000000000201.akv");
    auto b = blk::FileBackend::open(path);
    BOOST_REQUIRE(b);
    BOOST_TEST((*b)->metadata().owner_vm == vm_one);
    BOOST_TEST((*b)->metadata().capacity_sectors == volume_sectors);
    BOOST_TEST(((*b)->metadata().wrapped_key ==
                std::vector<std::byte>(wrapped_size, std::byte{wrapped_fill})));
    // A second create for the same volume is refused and changes nothing.
    BOOST_TEST((rig.create(vol_one, vm_two, rewrapped_fill) == oar::Status::failed));
    BOOST_TEST(blk::FileBackend::open(path).value()->metadata().owner_vm == vm_one);
}

BOOST_AUTO_TEST_CASE(attach_holds_io_until_the_key_then_encrypts) {
    Rig rig;
    BOOST_REQUIRE(rig.create(vol_one, vm_one) == oar::Status::ok);
    const unsigned serves = rig.t0.serves;
    BOOST_TEST((rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok));
    BOOST_TEST(rig.t0.serves == serves + 1);
    BOOST_TEST((rig.role->attached(fn0) == vol_one));
    BOOST_REQUIRE(rig.role->function(fn0) != nullptr);
    BOOST_TEST(rig.t0.served() == &rig.role->function(fn0)->pci());
    BOOST_TEST(rig.role->function(fn0)->awaiting_key());

    // The VMM opens the function: an FLR. The wait survives it.
    rig.t0.flr();
    BOOST_TEST(rig.role->function(fn0)->awaiting_key());

    // The guest probes before helm's key arrives: its I/O waits.
    Guest g{rig.ram0, *rig.t0.served()};
    BOOST_REQUIRE(g.up());
    const auto plain = marker();
    const auto w = g.post(RequestType::out, marker_sector, plain);
    BOOST_TEST(!rig.role->poll());
    BOOST_TEST(!g.completed(w));

    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::ok));
    static_cast<void>(rig.role->poll());
    BOOST_REQUIRE(g.completed(w));
    BOOST_TEST((g.status(w) == Status::ok));
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());
    BOOST_TEST(g.serial() == blk::volume_serial(vol_one));

    // Only ciphertext reaches the file, and never the key.
    const auto bytes = file_bytes(rig.role->volume_path(vol_one));
    BOOST_TEST(!contains(bytes, plain));
    const auto key = test_key();
    BOOST_TEST(!contains(bytes, key));
}

BOOST_AUTO_TEST_CASE(prepare_and_key_rules) {
    Rig rig;
    BOOST_REQUIRE(rig.create(vol_one, vm_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.create(vol_two, vm_two) == oar::Status::ok);

    BOOST_TEST((rig.prepare(7, vm_one, vol_one) == oar::Status::unknown_function));
    BOOST_TEST(
        (rig.role->prepare_function({.fn = fn0,
                                     .type = ak::helm::FunctionType::nic_vf,
                                     .vm_id = vm_one,
                                     .config = oar::NicConfig{}}) == oar::Status::wrong_type));
    // This role serves virtio-blk only; the other interfaces are a storage
    // VM's (storage-vm-nvme tasks 9 and 17).
    for (const auto i :
         {ak::proto::GuestBlockInterface::nvme, ak::proto::GuestBlockInterface::nvme_tcp,
          ak::proto::GuestBlockInterface::iscsi}) {
        BOOST_TEST((rig.role->prepare_function(
                        {.fn = fn0,
                         .type = ak::helm::FunctionType::blk_fn,
                         .vm_id = vm_one,
                         .config = oar::BlkConfig{.volume_id = vol_one, .interface = i}}) ==
                    oar::Status::unsupported));
    }
    BOOST_TEST(!rig.role->attached(fn0).has_value());
    BOOST_TEST(
        (rig.role->prepare_function(
             {.fn = fn0,
              .type = ak::helm::FunctionType::blk_fn,
              .vm_id = vm_one,
              .config = oar::BlkConfig{.volume_id = vol_one,
                                       .interface = ak::proto::GuestBlockInterface::virtio_blk}}) ==
         oar::Status::ok));
    BOOST_TEST((rig.clean(fn0) == oar::Status::ok));
    // Not the owner, or no such volume: refused, nothing attached.
    BOOST_TEST((rig.prepare(fn0, vm_two, vol_one) == oar::Status::failed));
    BOOST_TEST((rig.prepare(fn0, vm_one, 0x999) == oar::Status::failed));
    BOOST_TEST(!rig.role->attached(fn0).has_value());
    // A key for a function with nothing prepared, or for another volume.
    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::busy));
    BOOST_TEST((rig.deliver(9, vol_one) == oar::Status::unknown_function));

    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    BOOST_TEST((rig.prepare(fn0, vm_two, vol_two) == oar::Status::busy));  // fn taken
    BOOST_TEST((rig.prepare(fn1, vm_one, vol_one) == oar::Status::busy));  // volume taken
    BOOST_TEST((rig.deliver(fn0, vol_two) == oar::Status::busy));
    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::ok));
    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::busy));  // drop first
    BOOST_TEST((rig.role->drop_key({.fn = fn0, .volume_id = vol_two}) == oar::Status::busy));
    BOOST_TEST((rig.role->drop_key({.fn = fn0, .volume_id = vol_one}) == oar::Status::ok));
    BOOST_TEST(!rig.role->function(fn0)->holds_key());
    BOOST_TEST((rig.role->drop_key({.fn = fn1, .volume_id = vol_one}) == oar::Status::ok));

    // A transport that cannot take the function leaves the placeholder.
    rig.t1.fail = true;
    BOOST_TEST((rig.prepare(fn1, vm_two, vol_two) == oar::Status::failed));
    BOOST_TEST(!rig.role->attached(fn1).has_value());
}

BOOST_AUTO_TEST_CASE(cleaning_closes_the_volume) {
    Rig rig;
    BOOST_REQUIRE(rig.create(vol_one, vm_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    {
        Guest g{rig.ram0, *rig.t0.served()};
        BOOST_REQUIRE(g.up());
        BOOST_TEST((g.write(far_sector, marker()) == Status::ok));
    }
    auto* const attached_pci = rig.t0.served();

    BOOST_TEST(
        (rig.role->clean_function({.fn = fn0, .action = ak::helm::CleaningAction::reset_nic_vf}) ==
         oar::Status::wrong_type));
    BOOST_TEST((rig.clean(fn0) == oar::Status::ok));
    BOOST_TEST(!rig.role->attached(fn0).has_value());
    BOOST_TEST(rig.role->function(fn0) == nullptr);
    BOOST_TEST(rig.t0.served() != attached_pci);
    // The placeholder is back: a driver finds a disk it cannot read.
    Guest g{rig.ram0, *rig.t0.served()};
    BOOST_REQUIRE(g.up());
    const auto id = g.post(RequestType::in, far_sector, {}, blk::sector_size);
    BOOST_TEST((g.status(id) == Status::ioerr));
    BOOST_TEST((rig.clean(fn0) == oar::Status::ok));  // idempotent
    BOOST_TEST((rig.clean(5) == oar::Status::unknown_function));

    // The volume opens again, for its owner, with its data.
    BOOST_REQUIRE(rig.prepare(fn1, vm_one, vol_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.deliver(fn1, vol_one) == oar::Status::ok);
    Guest g1{rig.ram1, *rig.t1.served()};
    BOOST_REQUIRE(g1.up());
    BOOST_TEST(g1.read(far_sector) == marker(), boost::test_tools::per_element());
}

// .kiro/specs/block-volume-service/ Requirement 3.3: helm asks for the
// guest to let go, and the role says when it has.
BOOST_AUTO_TEST_CASE(eject_waits_for_the_guest_to_let_go) {
    Rig rig;
    const auto ask = [&](oar::EjectOp op, oar::FunctionNumber fn = fn0) {
        return rig.role->eject({.fn = fn, .op = op});
    };
    BOOST_REQUIRE(rig.create(vol_one, vm_one) == oar::Status::ok);
    // Nothing attached: nothing to ask for.
    BOOST_TEST((ask(oar::EjectOp::request).error() == oar::Status::busy));
    BOOST_TEST((ask(oar::EjectOp::query).value() == oar::EjectState::none));
    BOOST_TEST((ask(oar::EjectOp::query, 5).error() == oar::Status::unknown_function));

    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST((ask(oar::EjectOp::query).value() == oar::EjectState::none));
    BOOST_TEST((ask(oar::EjectOp::request).value() == oar::EjectState::requested));
    BOOST_TEST(rig.t0.served()->eject_requested());
    // Still mounted, as far as the device can tell: it keeps serving.
    rig.now += std::chrono::minutes{10};
    BOOST_TEST((ask(oar::EjectOp::query).value() == oar::EjectState::requested));
    BOOST_TEST((g.write(far_sector, marker()) == Status::ok));

    // The guest withdraws the disk.
    BOOST_REQUIRE(g.release());
    BOOST_TEST((ask(oar::EjectOp::query).value() == oar::EjectState::requested));
    rig.now += blk::release_quiet;
    BOOST_TEST((ask(oar::EjectOp::query).value() == oar::EjectState::released));
    BOOST_TEST((ask(oar::EjectOp::request).value() == oar::EjectState::released));  // idempotent

    // Withdrawn, then cleaned: the placeholder carries no request.
    BOOST_TEST((ask(oar::EjectOp::cancel).value() == oar::EjectState::none));
    BOOST_TEST((ask(oar::EjectOp::request).value() == oar::EjectState::requested));
    BOOST_TEST((rig.clean(fn0) == oar::Status::ok));
    BOOST_TEST(!rig.t0.served()->eject_requested());
    BOOST_TEST((ask(oar::EjectOp::query).value() == oar::EjectState::none));
}

BOOST_AUTO_TEST_CASE(rewrap_changes_the_owner_on_the_media) {
    Rig rig;
    BOOST_REQUIRE(rig.create(vol_one, vm_one) == oar::Status::ok);
    const std::vector<std::byte> rewrapped(wrapped_size, std::byte{rewrapped_fill});
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    // Not while it is attached.
    BOOST_TEST((rig.role->rewrap_volume(
                    {.volume_id = vol_one, .owner_vm = vm_two, .wrapped_key = rewrapped}) ==
                oar::Status::busy));
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
    BOOST_TEST((rig.role->rewrap_volume(
                    {.volume_id = vol_one, .owner_vm = vm_two, .wrapped_key = rewrapped}) ==
                oar::Status::ok));
    const auto m = blk::FileBackend::open(rig.role->volume_path(vol_one)).value()->metadata();
    BOOST_TEST(m.owner_vm == vm_two);
    BOOST_TEST((m.wrapped_key == rewrapped));
    BOOST_TEST((rig.prepare(fn0, vm_one, vol_one) == oar::Status::failed));
    BOOST_TEST((rig.prepare(fn0, vm_two, vol_one) == oar::Status::ok));
    BOOST_TEST((rig.role->rewrap_volume(
                    {.volume_id = 0x999, .owner_vm = vm_two, .wrapped_key = rewrapped}) ==
                oar::Status::failed));
}

BOOST_AUTO_TEST_CASE(delete_erases_even_an_attached_volume) {
    Rig rig;
    BOOST_REQUIRE(rig.create(vol_one, vm_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    const auto path = rig.role->volume_path(vol_one);
    BOOST_REQUIRE(std::filesystem::exists(path));

    // DESTROY_VM without persist_volumes: helm deletes before the function
    // is cleaned. The role lets go of it, then erases.
    BOOST_TEST((rig.role->delete_volume({.volume_id = vol_one}) == oar::Status::ok));
    BOOST_TEST(!std::filesystem::exists(path));
    BOOST_TEST(!rig.role->attached(fn0).has_value());
    // A retried delete is not an error.
    BOOST_TEST((rig.role->delete_volume({.volume_id = vol_one}) == oar::Status::ok));
    BOOST_TEST((rig.clean(fn0) == oar::Status::ok));
}

// helm's real KeyStore and OarLink against the role over a socket pair:
// the wrapped key helm keeps is the one on the media, and the unwrapped key
// helm delivers is the one the data is encrypted with.
BOOST_AUTO_TEST_CASE(helm_drives_the_role_over_the_sideband) {
    Rig rig;
    auto se = ak::helm::SoftwareSecureElement::ephemeral();
    BOOST_REQUIRE(se);
    ak::helm::KeyStore keys{*se};
    BOOST_REQUIRE(keys.create_vm_key(vm_one));
    BOOST_REQUIRE(keys.create_volume_key(vol_one, vm_one));
    const auto wrapped = keys.find_volume_key(vol_one).value();

    auto pair = ak::helm::SocketBinding::make_pair();
    BOOST_REQUIRE(pair);
    ak::helm::OarLink link{*pair->first, {.address = helm_side, .timeout = link_timeout}};
    ak::helm::OarEndpoint endpoint{*pair->second, {.address = helm_side.reversed()}};
    {
        const std::jthread server{[&](const std::stop_token& stop) {
            while (!stop.stop_requested()) {
                auto r = endpoint.serve_one(*rig.role, serve_poll);
                if (!r && r.error() != ak::helm::BindingError::timed_out) {
                    return;
                }
            }
        }};
        BOOST_TEST(link.function_inventory().value().functions.size() == function_count);
        BOOST_TEST(link.create_volume({.volume_id = vol_one,
                                       .owner_vm = vm_one,
                                       .capacity_sectors = volume_sectors,
                                       .block_size = blk::sector_size,
                                       .wrapped_key = wrapped.key.bytes()})
                       .has_value());
        BOOST_TEST(link.prepare_function({.fn = fn1,
                                          .type = ak::helm::FunctionType::blk_fn,
                                          .vm_id = vm_one,
                                          .config = oar::BlkConfig{.volume_id = vol_one}})
                       .has_value());
        auto key = keys.unwrap_volume_key(vol_one, vm_one);
        BOOST_REQUIRE(key);
        BOOST_TEST(link.deliver_key(fn1, vol_one, std::move(*key)).has_value());
    }
    // The media holds exactly helm's wrapped blob.
    const auto m = blk::FileBackend::open(rig.role->volume_path(vol_one)).value()->metadata();
    BOOST_TEST(std::ranges::equal(m.wrapped_key, wrapped.key.bytes()));

    Guest g{rig.ram1, *rig.t1.served()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST((g.write(marker_sector, marker()) == Status::ok));
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
    BOOST_TEST(!contains(file_bytes(rig.role->volume_path(vol_one)), marker()));
}

// ---- image volumes (task 13) ---------------------------------------------

// A 96 KiB image (one full 64 KiB chunk and a 32 KiB tail) of numbered
// sectors, the marker at marker_sector; the 128 KiB volume reads zeros past it.
constexpr std::uint64_t image_sectors = 192;

auto image_raw() -> std::vector<std::byte> {
    std::vector<std::byte> raw(image_sectors * blk::sector_size);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<std::byte>((i / blk::sector_size) + 1);
    }
    const auto m = marker();
    std::ranges::copy(m,
                      raw.begin() + static_cast<std::ptrdiff_t>(marker_sector * blk::sector_size));
    return raw;
}

auto sector_of(const std::vector<std::byte>& raw, std::uint64_t sector) -> std::vector<std::byte> {
    const auto from = static_cast<std::ptrdiff_t>(sector * blk::sector_size);
    return {raw.begin() + from, raw.begin() + from + static_cast<std::ptrdiff_t>(blk::sector_size)};
}

BOOST_AUTO_TEST_CASE(image_volume_create_writes_only_a_header) {
    Rig rig{true};
    const auto name = rig.publish(image_raw());
    BOOST_TEST((rig.create_image(vol_one, vm_one, name) == oar::Status::ok));
    const auto path = rig.role->volume_path(vol_one);
    BOOST_TEST(std::filesystem::file_size(path) == blk::metadata_block_size);
    const auto m = blk::FileBackend::read_metadata(path);
    BOOST_REQUIRE(m.has_value());
    BOOST_REQUIRE(m->image.has_value());
    BOOST_TEST(m->image->store_id == image_store_id);
    BOOST_TEST((m->image->name == name));
    BOOST_TEST(m->wrapped_key.empty());
    BOOST_TEST((rig.create_image(vol_one, vm_one, name) == oar::Status::failed));  // exists
    // A store the role does not know, or a role with no image stores.
    BOOST_TEST((rig.create_image(vol_two, vm_one, name, 9) == oar::Status::unsupported));
    Rig plain;
    BOOST_TEST((plain.create_image(vol_two, vm_one, name) == oar::Status::unsupported));
    // A plain image volume has no key to rewrap; delete works.
    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    BOOST_TEST((rig.role->rewrap_volume(
                    {.volume_id = vol_one, .owner_vm = vm_two, .wrapped_key = wrapped}) ==
                oar::Status::failed));
    BOOST_TEST((rig.role->delete_volume({.volume_id = vol_one}) == oar::Status::ok));
    BOOST_TEST(!std::filesystem::exists(path));
}

BOOST_AUTO_TEST_CASE(image_volume_serves_the_image_and_forgets_writes) {
    Rig rig{true};
    const auto raw = image_raw();
    const auto name = rig.publish(raw);
    BOOST_REQUIRE(rig.create_image(vol_one, vm_one, name) == oar::Status::ok);
    BOOST_TEST((rig.prepare(fn0, vm_two, vol_one) == oar::Status::failed));  // not the owner
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    rig.t0.flr();  // the VMM opens the function
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);

    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
    BOOST_TEST(g.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_TEST(g.read(far_sector) == std::vector<std::byte>(blk::sector_size),
               boost::test_tools::per_element());  // past the image: zeros
    BOOST_TEST(g.serial() == blk::volume_serial(vol_one));

    // Writes land in the overlay and read back...
    const std::vector<std::byte> mine(blk::sector_size, std::byte{0xEE});
    BOOST_TEST((g.write(3, mine) == Status::ok));
    BOOST_TEST((g.write(far_sector, mine) == Status::ok));
    BOOST_TEST(g.read(3) == mine, boost::test_tools::per_element());
    BOOST_TEST(g.read(far_sector) == mine, boost::test_tools::per_element());
    // ...never reaching the object store or the volume file.
    const auto stored = rig.store.get(
        objstore::image_data_key(image_prefix, objstore::image_name_hex(name)), 1U << 20U, {});
    BOOST_TEST(!contains(*stored, mine));
    BOOST_TEST(std::filesystem::file_size(rig.role->volume_path(vol_one)) ==
               blk::metadata_block_size);

    // An FLR takes the key and the overlay: with a new key the image is as
    // it was.
    rig.t0.flr();
    BOOST_TEST(!rig.role->function(fn0)->holds_key());
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    Guest g2{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g2.up());
    BOOST_TEST(g2.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_TEST(g2.read(far_sector) == std::vector<std::byte>(blk::sector_size),
               boost::test_tools::per_element());

    // So does drop_key, and so does detach (cleaning) and a new attachment.
    BOOST_TEST((g2.write(3, mine) == Status::ok));
    BOOST_TEST((rig.role->drop_key({.fn = fn0, .volume_id = vol_one}) == oar::Status::ok));
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    BOOST_TEST(g2.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_TEST((g2.write(3, mine) == Status::ok));
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
    BOOST_TEST(!rig.role->attached(fn0).has_value());
    BOOST_REQUIRE(rig.prepare(fn1, vm_one, vol_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.deliver(fn1, vol_one) == oar::Status::ok);
    Guest g3{rig.ram1, *rig.t1.served(), rig.role.get()};
    BOOST_REQUIRE(g3.up());
    BOOST_TEST(g3.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(image_volume_serves_writes_and_flushes_behind_a_miss) {
    Rig rig{true};
    const auto raw = image_raw();
    const auto name = rig.publish(raw);
    BOOST_REQUIRE(rig.create_image(vol_one, vm_one, name) == oar::Status::ok);
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());

    // The read misses and waits for a fetch the store holds back; the
    // write and flush queued behind it complete anyway.
    rig.store.hold();
    const auto read = g.post(RequestType::in, 3, {}, blk::sector_size);
    const std::vector<std::byte> mine(blk::sector_size, std::byte{0xEE});
    const auto write = g.post(RequestType::out, far_sector, mine);
    const auto flush = g.post(RequestType::flush, 0);
    BOOST_TEST(!g.completed(read));
    BOOST_REQUIRE(g.completed(write));
    BOOST_REQUIRE(g.completed(flush));
    BOOST_TEST((g.status(write) == Status::ok));
    BOOST_TEST((g.status(flush) == Status::ok));

    rig.store.release();
    BOOST_REQUIRE(g.wait(read));
    BOOST_TEST((g.status(read) == Status::ok));
    BOOST_TEST(g.data(read) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_TEST(g.read(far_sector) == mine, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(image_in_flight_must_fit_the_queue) {
    TempDir dir;
    GuestRam ram;
    FakeTransport t{ram};
    for (const std::uint16_t n : {std::uint16_t{0}, std::uint16_t{ak::test::test_queue_size + 1}}) {
        blk::RoleConfig c;
        c.volume_dir = dir.path;
        c.queue_size = ak::test::test_queue_size;
        c.image_max_in_flight = n;
        const bool created = blk::BlkRole::create(std::move(c), {&t}).has_value();
        BOOST_TEST(!created);
    }
}

BOOST_AUTO_TEST_CASE(image_volume_refuses_a_missing_or_wrong_image) {
    Rig rig{true};
    const auto name = rig.publish(image_raw());
    // Named but never published.
    oar::ImageName missing = name;
    missing[0] ^= std::byte{1};
    BOOST_REQUIRE(rig.create_image(vol_one, vm_one, missing) == oar::Status::ok);
    BOOST_TEST((rig.prepare(fn0, vm_one, vol_one) == oar::Status::failed));
    BOOST_TEST(!rig.role->attached(fn0).has_value());

    // The store answers with another image's manifest under this name.
    auto other = image_raw();
    other[0] = std::byte{0x77};
    const auto other_name = rig.publish(other);
    const auto other_manifest = rig.store.get(
        objstore::image_manifest_key(image_prefix, objstore::image_name_hex(other_name)), 1U << 26U,
        {});
    rig.store.put(objstore::image_manifest_key(image_prefix, objstore::image_name_hex(missing)),
                  *other_manifest);
    BOOST_TEST((rig.prepare(fn0, vm_one, vol_one) == oar::Status::failed));

    // An encrypted image whose volume holds no image key (task 15).
    const auto key = test_key();
    const auto secret = rig.publish(image_raw(), blk::XtsKey{key});
    BOOST_REQUIRE(rig.create_image(vol_two, vm_one, secret) == oar::Status::ok);
    BOOST_TEST((rig.prepare(fn0, vm_one, vol_two) == oar::Status::failed));
    // A plain image whose volume holds one.
    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    BOOST_REQUIRE(rig.role->create_volume({.volume_id = 0x204,
                                           .owner_vm = vm_one,
                                           .capacity_sectors = volume_sectors,
                                           .block_size = blk::sector_size,
                                           .wrapped_key = wrapped,
                                           .image_store = image_store_id,
                                           .image_name = name}) == oar::Status::ok);
    BOOST_TEST((rig.prepare(fn0, vm_one, 0x204) == oar::Status::failed));

    // The image is fine but the volume is smaller than it.
    BOOST_REQUIRE(rig.role->create_volume({.volume_id = 0x203,
                                           .owner_vm = vm_one,
                                           .capacity_sectors = image_sectors - 8,
                                           .block_size = blk::sector_size,
                                           .wrapped_key = {},
                                           .image_store = image_store_id,
                                           .image_name = name}) == oar::Status::ok);
    BOOST_TEST((rig.prepare(fn0, vm_one, 0x203) == oar::Status::failed));
    BOOST_TEST(!rig.role->attached(fn0).has_value());
}

// ---- encrypted images (task 15) ------------------------------------------

// K_img, distinct from the attachment key test_key() delivers.
auto image_key_bytes() -> std::array<std::byte, blk::xts_key_size> {
    std::array<std::byte, blk::xts_key_size> k{};
    for (std::size_t i = 0; i < k.size(); ++i) {
        k[i] = static_cast<std::byte>(0x90 + i);
    }
    return k;
}

BOOST_AUTO_TEST_CASE(encrypted_image_volume_decrypts_with_the_image_key) {
    Rig rig{true};
    const auto raw = image_raw();
    const auto k_img = image_key_bytes();
    const auto name = rig.publish(raw, blk::XtsKey{k_img});
    // What the store holds is ciphertext.
    const auto stored = rig.store.get(
        objstore::image_data_key(image_prefix, objstore::image_name_hex(name)), 1U << 20U, {});
    BOOST_REQUIRE(stored.has_value());
    BOOST_TEST(!contains(*stored, marker()));

    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    BOOST_REQUIRE(rig.role->create_volume({.volume_id = vol_one,
                                           .owner_vm = vm_one,
                                           .capacity_sectors = volume_sectors,
                                           .block_size = blk::sector_size,
                                           .wrapped_key = wrapped,
                                           .image_store = image_store_id,
                                           .image_name = name}) == oar::Status::ok);
    const auto m = blk::FileBackend::read_metadata(rig.role->volume_path(vol_one));
    BOOST_REQUIRE(m.has_value());
    BOOST_TEST((m->wrapped_key == wrapped));
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    rig.t0.flr();

    // Without K_img the key is refused and the function stays keyless.
    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::failed));
    BOOST_TEST(!rig.role->function(fn0)->holds_key());
    BOOST_REQUIRE(rig.deliver(fn0, vol_one, blk::XtsKey{k_img}) == oar::Status::ok);

    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
    BOOST_TEST(g.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_TEST(g.read(far_sector) == std::vector<std::byte>(blk::sector_size),
               boost::test_tools::per_element());
    const std::vector<std::byte> mine(blk::sector_size, std::byte{0xEE});
    BOOST_TEST((g.write(3, mine) == Status::ok));
    BOOST_TEST(g.read(3) == mine, boost::test_tools::per_element());

    // Dropping the key drops K_img too: a new delivery needs it again, and
    // the overlay is gone.
    BOOST_TEST((rig.role->drop_key({.fn = fn0, .volume_id = vol_one}) == oar::Status::ok));
    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::failed));
    BOOST_REQUIRE(rig.deliver(fn0, vol_one, blk::XtsKey{k_img}) == oar::Status::ok);
    BOOST_TEST(g.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);

    // A disk volume takes no image key.
    BOOST_REQUIRE(rig.create(vol_two, vm_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.prepare(fn1, vm_one, vol_two) == oar::Status::ok);
    BOOST_TEST((rig.deliver(fn1, vol_two, blk::XtsKey{k_img}) == oar::Status::failed));
    BOOST_TEST(!rig.role->function(fn1)->holds_key());
    BOOST_TEST((rig.deliver(fn1, vol_two) == oar::Status::ok));
}

BOOST_AUTO_TEST_CASE(encrypted_image_volume_rewraps_its_image_key) {
    Rig rig{true};
    const auto k_img = image_key_bytes();
    const auto name = rig.publish(image_raw(), blk::XtsKey{k_img});
    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    const std::vector<std::byte> rewrapped(wrapped_size, std::byte{rewrapped_fill});
    BOOST_REQUIRE(rig.role->create_volume({.volume_id = vol_one,
                                           .owner_vm = vm_one,
                                           .capacity_sectors = volume_sectors,
                                           .block_size = blk::sector_size,
                                           .wrapped_key = wrapped,
                                           .image_store = image_store_id,
                                           .image_name = name}) == oar::Status::ok);
    // Not while attached.
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_one) == oar::Status::ok);
    BOOST_TEST((rig.role->rewrap_volume(
                    {.volume_id = vol_one, .owner_vm = vm_two, .wrapped_key = rewrapped}) ==
                oar::Status::busy));
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
    BOOST_TEST((rig.role->rewrap_volume(
                    {.volume_id = vol_one, .owner_vm = vm_two, .wrapped_key = rewrapped}) ==
                oar::Status::ok));
    const auto m = blk::FileBackend::read_metadata(rig.role->volume_path(vol_one));
    BOOST_REQUIRE(m.has_value());
    BOOST_TEST(m->owner_vm == vm_two);
    BOOST_TEST((m->wrapped_key == rewrapped));
    BOOST_REQUIRE(m->image.has_value());
    BOOST_TEST((m->image->name == name));
    // The new owner attaches it; the old one no longer can.
    BOOST_TEST((rig.prepare(fn0, vm_one, vol_one) == oar::Status::failed));
    BOOST_REQUIRE(rig.prepare(fn0, vm_two, vol_one) == oar::Status::ok);
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_one, blk::XtsKey{k_img}) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
}

// The whole path: the controller's ImageKey into helm's KeyStore, the
// wrapped K_img onto the media through OarLink, and K_img delivered with
// the ephemeral key in one deliver_key over the sideband.
BOOST_AUTO_TEST_CASE(helm_delivers_an_encrypted_image_key_over_the_sideband) {
    Rig rig{true};
    const auto raw = image_raw();
    const auto k_img = image_key_bytes();
    const auto name = rig.publish(raw, blk::XtsKey{k_img});

    auto se = ak::helm::SoftwareSecureElement::ephemeral();
    BOOST_REQUIRE(se);
    ak::helm::KeyStore keys{*se};
    BOOST_REQUIRE(keys.create_vm_key(vm_one));
    auto frame = ak::helm::seal_image_key(se->transport_public_key().value(),
                                          {.server_id = 1,
                                           .volume_id = vol_one,
                                           .owner_vm = vm_one,
                                           .hpke_enc = {},
                                           .wrapped_key = {}},
                                          k_img);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(keys.put_image_key(*frame));
    BOOST_REQUIRE(keys.import_image_key(vol_one, vm_one));
    const auto wrapped = keys.find_volume_key(vol_one).value();

    auto pair = ak::helm::SocketBinding::make_pair();
    BOOST_REQUIRE(pair);
    ak::helm::OarLink link{*pair->first, {.address = helm_side, .timeout = link_timeout}};
    ak::helm::OarEndpoint endpoint{*pair->second, {.address = helm_side.reversed()}};
    {
        const std::jthread server{[&](const std::stop_token& stop) {
            while (!stop.stop_requested()) {
                auto r = endpoint.serve_one(*rig.role, serve_poll);
                if (!r && r.error() != ak::helm::BindingError::timed_out) {
                    return;
                }
            }
        }};
        BOOST_TEST(link.create_volume({.volume_id = vol_one,
                                       .owner_vm = vm_one,
                                       .capacity_sectors = volume_sectors,
                                       .block_size = blk::sector_size,
                                       .wrapped_key = wrapped.key.bytes(),
                                       .image_store = image_store_id,
                                       .image_name = name})
                       .has_value());
        BOOST_TEST(link.prepare_function({.fn = fn1,
                                          .type = ak::helm::FunctionType::blk_fn,
                                          .vm_id = vm_one,
                                          .config = oar::BlkConfig{.volume_id = vol_one}})
                       .has_value());
        auto ephemeral = keys.create_ephemeral_key();
        auto image_key = keys.unwrap_volume_key(vol_one, vm_one);
        BOOST_REQUIRE(ephemeral);
        BOOST_REQUIRE(image_key);
        BOOST_TEST(link.deliver_key(fn1, vol_one, std::move(*ephemeral), std::move(*image_key))
                       .has_value());
    }
    // The media holds exactly helm's wrapped K_img.
    const auto m = blk::FileBackend::read_metadata(rig.role->volume_path(vol_one)).value();
    BOOST_TEST(std::ranges::equal(m.wrapped_key, wrapped.key.bytes()));

    Guest g{rig.ram1, *rig.t1.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
    BOOST_TEST(g.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(network_volume_serves_the_guest_through_hold) {
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    BOOST_REQUIRE((rig.role->prepare_function(
                       {.fn = fn0,
                        .type = ak::helm::FunctionType::blk_fn,
                        .vm_id = vm_one,
                        .config = oar::BlkConfig{.volume_id = vol_one,
                                                 .attachment_id = net_attachment,
                                                 .generation = 1}}) == oar::Status::ok));
    BOOST_TEST((rig.role->attached(fn0) == vol_one));
    BOOST_TEST(rig.role->function(fn0)->awaiting_key());
    rig.t0.flr();  // the VMM opens the function
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);

    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.serial() == blk::volume_serial(vol_one));
    const auto plain = marker();
    const auto w = g.post(RequestType::out, marker_sector, plain);
    BOOST_REQUIRE(g.wait(w));
    BOOST_TEST((g.status(w) == Status::ok));
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());

    // A new epoch re-routes the live attachment; it keeps serving.
    BOOST_REQUIRE(hold.apply(net_config(hold_id, hold.port(), 2)));
    BOOST_TEST((rig.role->replica_config(frame_of(net_config(compute_id, hold.port(), 2))) ==
                oar::Status::ok));
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());
    BOOST_TEST(rig.role->function(fn0)->geometry().capacity_sectors == volume_sectors);

    // A resize epoch grows the guest's disk online (Requirement 10.3): the
    // hold first, then the function, whose capacity the guest can re-read.
    auto grown = net_config(hold_id, hold.port(), 3);
    grown.capacity_blocks = 2 * volume_sectors;
    BOOST_REQUIRE(hold.apply(grown));
    grown.server_id = compute_id;
    BOOST_TEST((rig.role->replica_config(frame_of(grown)) == oar::Status::ok));
    BOOST_TEST(rig.role->function(fn0)->geometry().capacity_sectors == 2 * volume_sectors);
    BOOST_TEST(*rig.role->function(fn0)->read_config(blk::blk_cfg::capacity, 8) ==
               2 * volume_sectors);
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());

    // Detach closes the session and frees the function.
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
    BOOST_TEST(!rig.role->attached(fn0).has_value());
}

// ---- foreign-key restores (block-volume task 23) ------------------------------

auto image_source(const oar::ImageName& name) -> ak::proto::VolumeSource {
    ak::proto::VolumeSource src{.kind = ak::proto::SourceKind::image,
                                .store_id = image_store_id,
                                .hydrate_mib_per_s = 64,
                                .manifest_name = {}};
    std::ranges::copy(name, src.manifest_name.begin());
    return src;
}

auto restored_config(std::uint64_t server, std::uint16_t port, const oar::ImageName& name)
    -> ak::proto::ReplicaConfig {
    auto c = net_config(server, port);
    c.source = image_source(name);
    return c;
}

auto attach_network(Rig& rig, oar::FunctionNumber fn) -> oar::Status {
    return rig.role->prepare_function(
        {.fn = fn,
         .type = ak::helm::FunctionType::blk_fn,
         .vm_id = vm_one,
         .config = oar::BlkConfig{
             .volume_id = vol_one, .attachment_id = net_attachment, .generation = 1}});
}

BOOST_AUTO_TEST_CASE(network_volume_restores_from_a_public_image) {
    ak::test::TestCa ca{"storage CA"};
    Rig rig{true, compute_tls(ca)};
    const auto raw = image_raw();
    const auto name = rig.publish(raw);
    Hold hold{ca, image_source(name)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(
                       restored_config(compute_id, hold.port(), name))) == oar::Status::ok));
    BOOST_REQUIRE(attach_network(rig, fn0) == oar::Status::ok);
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);

    // The guest sees the image, hydrated under the volume's key as it reads.
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
    BOOST_TEST(g.read(3) == sector_of(raw, 3), boost::test_tools::per_element());
    BOOST_TEST(g.read(far_sector) == std::vector<std::byte>(blk::sector_size),
               boost::test_tools::per_element());
    // Its writes are the volume's: they stay, over a detach and a new
    // attachment, beside the image's blocks.
    const std::vector<std::byte> mine(blk::sector_size, std::byte{0xEE});
    const auto w = g.post(RequestType::out, 130, mine);
    BOOST_REQUIRE(g.wait(w));
    BOOST_TEST((g.status(w) == Status::ok));
    BOOST_TEST(g.read(130) == mine, boost::test_tools::per_element());
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);

    BOOST_REQUIRE(attach_network(rig, fn1) == oar::Status::ok);
    rig.t1.flr();
    // A plain image takes no image key.
    const auto k_img = image_key_bytes();
    BOOST_TEST((rig.deliver(fn1, vol_one, blk::XtsKey{k_img}) == oar::Status::failed));
    BOOST_REQUIRE(rig.deliver(fn1, vol_one) == oar::Status::ok);
    Guest g1{rig.ram1, *rig.t1.served(), rig.role.get()};
    BOOST_REQUIRE(g1.up());
    BOOST_TEST(g1.read(130) == mine, boost::test_tools::per_element());
    BOOST_TEST(g1.read(131) == sector_of(raw, 131), boost::test_tools::per_element());
    BOOST_REQUIRE(rig.clean(fn1) == oar::Status::ok);
}

BOOST_AUTO_TEST_CASE(network_volume_restores_from_an_encrypted_image) {
    ak::test::TestCa ca{"storage CA"};
    Rig rig{true, compute_tls(ca)};
    const auto raw = image_raw();
    const auto k_img = image_key_bytes();
    const auto name = rig.publish(raw, blk::XtsKey{k_img});
    Hold hold{ca, image_source(name)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(
                       restored_config(compute_id, hold.port(), name))) == oar::Status::ok));
    BOOST_REQUIRE(attach_network(rig, fn0) == oar::Status::ok);
    rig.t0.flr();
    // Without K_img the key is refused and the function stays keyless.
    BOOST_TEST((rig.deliver(fn0, vol_one) == oar::Status::failed));
    BOOST_TEST(!rig.role->function(fn0)->holds_key());
    BOOST_REQUIRE(rig.deliver(fn0, vol_one, blk::XtsKey{k_img}) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == marker(), boost::test_tools::per_element());
    BOOST_TEST(g.read(150) == sector_of(raw, 150), boost::test_tools::per_element());
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
}

BOOST_AUTO_TEST_CASE(network_volume_refuses_a_missing_source_image) {
    ak::test::TestCa ca{"storage CA"};
    Rig rig{true, compute_tls(ca)};
    oar::ImageName missing{};
    missing[0] = std::byte{9};
    Hold hold{ca, image_source(missing)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(
                       restored_config(compute_id, hold.port(), missing))) == oar::Status::ok));
    BOOST_TEST((attach_network(rig, fn0) == oar::Status::failed));
    BOOST_TEST(!rig.role->attached(fn0).has_value());
}

// ---- local <-> network conversion (block-volume task 23.2) ----------------

auto other_key(std::uint8_t base) -> std::array<std::byte, blk::xts_key_size> {
    std::array<std::byte, blk::xts_key_size> k{};
    for (std::size_t i = 0; i < k.size(); ++i) {
        k[i] = static_cast<std::byte>(base + (i * 3) + (i < half_key ? 0 : 0x40));
    }
    return k;
}

auto copy_request(oar::CopyOp op, oar::CopyDirection d, std::uint64_t local) -> oar::CopyVolume {
    return {.op = op,
            .direction = d,
            .mib_per_s = 0,
            .local_volume_id = local,
            .network_volume_id = vol_one,
            .attachment_id = net_attachment,
            .generation = 1,
            .local_key = std::nullopt,
            .network_key = std::nullopt};
}

// Polls the role until the copy of `local` ends; its last answer.
auto run_copy(Rig& rig, std::uint64_t local, oar::CopyDirection d) -> oar::CopyAnswer {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline) {
        static_cast<void>(rig.role->poll());
        const auto a = rig.role->copy_volume(copy_request(oar::CopyOp::query, d, local));
        BOOST_REQUIRE(a.has_value());
        if (a->state != oar::CopyVolumeState::copying) {
            return *a;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_FAIL("the copy did not finish");
    return {};
}

auto start_copy(Rig& rig, oar::CopyDirection d, std::uint64_t local,
                const std::array<std::byte, blk::xts_key_size>& local_key,
                const std::array<std::byte, blk::xts_key_size>& network_key)
    -> std::expected<oar::CopyAnswer, oar::Status> {
    auto r = copy_request(oar::CopyOp::start, d, local);
    r.local_key = std::span<const std::byte, blk::xts_key_size>{local_key};
    r.network_key = std::span<const std::byte, blk::xts_key_size>{network_key};
    return rig.role->copy_volume(r);
}

BOOST_AUTO_TEST_CASE(converts_a_local_volume_to_network_and_back) {
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    const auto local_key = test_key();
    const auto network_key = other_key(0x21);
    const auto back_key = other_key(0x57);

    // A local volume with a guest's write in it.
    BOOST_REQUIRE(rig.create(vol_two, vm_one) == oar::Status::ok);
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_two) == oar::Status::ok);
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_two) == oar::Status::ok);
    const auto plain = marker();
    {
        Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
        BOOST_REQUIRE(g.up());
        BOOST_REQUIRE(g.write(marker_sector, plain) == Status::ok);
    }
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);

    // Into a new network volume, through a utility attachment.
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    const auto started =
        start_copy(rig, oar::CopyDirection::to_network, vol_two, local_key, network_key);
    BOOST_REQUIRE(started.has_value());
    BOOST_TEST((started->state == oar::CopyVolumeState::copying));
    BOOST_TEST(started->total_bytes == volume_sectors * blk::sector_size);
    // Both volumes are taken while it runs.
    BOOST_TEST((rig.prepare(fn1, vm_one, vol_two) == oar::Status::busy));
    BOOST_TEST((attach_network(rig, fn1) == oar::Status::busy));
    BOOST_TEST(
        (start_copy(rig, oar::CopyDirection::to_network, vol_two, local_key, network_key).error() ==
         oar::Status::busy));
    const auto done = run_copy(rig, vol_two, oar::CopyDirection::to_network);
    BOOST_TEST_REQUIRE((done.state == oar::CopyVolumeState::completed));
    BOOST_TEST(done.done_bytes == done.total_bytes);
    BOOST_TEST(done.written_bytes == blk::sector_size);  // the one sector written
    // It stays queryable until released, then is gone.
    BOOST_TEST((rig.role
                    ->copy_volume(
                        copy_request(oar::CopyOp::release, oar::CopyDirection::to_network, vol_two))
                    .value()
                    .state == oar::CopyVolumeState::completed));
    BOOST_TEST((
        rig.role
            ->copy_volume(copy_request(oar::CopyOp::query, oar::CopyDirection::to_network, vol_two))
            .value() == oar::CopyAnswer{}));

    // The network volume holds the guest's data under its own key.
    BOOST_REQUIRE(attach_network(rig, fn1) == oar::Status::ok);
    rig.t1.flr();
    BOOST_REQUIRE(
        (rig.role->deliver_key(
             {.fn = fn1, .volume_id = vol_one, .key = network_key, .image_key = std::nullopt}) ==
         oar::Status::ok));
    {
        Guest g{rig.ram1, *rig.t1.served(), rig.role.get()};
        BOOST_REQUIRE(g.up());
        BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());
        BOOST_TEST((g.read(marker_sector + 1) != plain));  // never written
    }
    BOOST_REQUIRE(rig.clean(fn1) == oar::Status::ok);

    // And back into a new local volume under yet another key.
    constexpr std::uint64_t vol_three = 0x203;
    BOOST_REQUIRE(rig.create(vol_three, vm_two) == oar::Status::ok);
    BOOST_REQUIRE(start_copy(rig, oar::CopyDirection::to_local, vol_three, back_key, network_key)
                      .has_value());
    const auto back = run_copy(rig, vol_three, oar::CopyDirection::to_local);
    BOOST_TEST_REQUIRE((back.state == oar::CopyVolumeState::completed));
    BOOST_TEST(back.written_bytes == blk::sector_size);
    BOOST_REQUIRE(rig.role
                      ->copy_volume(copy_request(oar::CopyOp::release, oar::CopyDirection::to_local,
                                                 vol_three))
                      .has_value());
    BOOST_REQUIRE(rig.prepare(fn0, vm_two, vol_three) == oar::Status::ok);
    rig.t0.flr();
    BOOST_REQUIRE(
        (rig.role->deliver_key(
             {.fn = fn0, .volume_id = vol_three, .key = back_key, .image_key = std::nullopt}) ==
         oar::Status::ok));
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
}

BOOST_AUTO_TEST_CASE(conversion_refuses_what_it_cannot_copy) {
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    const auto k = test_key();
    const auto to_net = oar::CopyDirection::to_network;
    BOOST_REQUIRE(rig.create(vol_two, vm_one) == oar::Status::ok);
    // No config for the network volume yet.
    BOOST_TEST((start_copy(rig, to_net, vol_two, k, k).error() == oar::Status::failed));
    // A read-only attachment cannot take the copy.
    BOOST_REQUIRE(
        (rig.role->replica_config(frame_of(net_config(
             compute_id, hold.port(), 1, ak::proto::AttachMode::ro))) == oar::Status::ok));
    BOOST_TEST((start_copy(rig, to_net, vol_two, k, k).error() == oar::Status::failed));
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port(), 2))) ==
                   oar::Status::ok));
    // A wrong attachment generation, or a missing local volume.
    auto r = copy_request(oar::CopyOp::start, to_net, vol_two);
    r.generation = 2;
    r.local_key = std::span<const std::byte, blk::xts_key_size>{k};
    r.network_key = std::span<const std::byte, blk::xts_key_size>{k};
    BOOST_TEST((rig.role->copy_volume(r).error() == oar::Status::failed));
    BOOST_TEST((start_copy(rig, to_net, 0x2FF, k, k).error() == oar::Status::failed));
    // An attached local volume is busy.
    BOOST_REQUIRE(rig.prepare(fn0, vm_one, vol_two) == oar::Status::ok);
    BOOST_TEST((start_copy(rig, to_net, vol_two, k, k).error() == oar::Status::busy));
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
    // Deleting a volume mid-copy ends the copy.
    BOOST_REQUIRE(start_copy(rig, to_net, vol_two, k, other_key(9)).has_value());
    BOOST_REQUIRE(rig.role->delete_volume({.volume_id = vol_two}) == oar::Status::ok);
    BOOST_TEST(rig.role->copier(vol_two) == nullptr);
    // Without a storage certificate there is no network side.
    Rig bare{false};
    BOOST_REQUIRE(bare.create(vol_two, vm_one) == oar::Status::ok);
    BOOST_REQUIRE((bare.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    BOOST_TEST((start_copy(bare, to_net, vol_two, k, k).error() == oar::Status::failed));
}

// kythira khold-block-service Requirement 9.9: the initiator's faults go
// to helm as reports; here, a config that drops the attachment fences it.
BOOST_AUTO_TEST_CASE(network_volume_faults_become_reports) {
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    BOOST_REQUIRE((rig.role->prepare_function(
                       {.fn = fn0,
                        .type = ak::helm::FunctionType::blk_fn,
                        .vm_id = vm_one,
                        .config = oar::BlkConfig{.volume_id = vol_one,
                                                 .attachment_id = net_attachment,
                                                 .generation = 1}}) == oar::Status::ok));
    static_cast<void>(rig.role->poll());
    auto none = rig.role->hold_reports({.ack = 0, .offset = 0});
    BOOST_REQUIRE(none.has_value());
    BOOST_TEST(none->total == 0U);

    auto detached = net_config(compute_id, hold.port(), 2);
    detached.attachments.clear();
    BOOST_TEST((rig.role->replica_config(frame_of(detached)) == oar::Status::ok));
    static_cast<void>(rig.role->poll());
    auto chunk = rig.role->hold_reports({.ack = 0, .offset = 0});
    BOOST_REQUIRE(chunk.has_value());
    BOOST_REQUIRE(chunk->total != 0U);
    BOOST_REQUIRE(chunk->chunk.size() == chunk->total);
    const auto rep = ak::proto::decode_report(chunk->chunk);
    BOOST_REQUIRE(rep.has_value());
    BOOST_TEST(rep->server_id == compute_id);
    const auto* st = std::get_if<ak::proto::AttachmentStatus>(&rep->body);
    BOOST_REQUIRE(st != nullptr);
    BOOST_TEST(st->attachment_id == net_attachment);
    BOOST_TEST(st->volume_id == vol_one);
    BOOST_TEST(st->generation == 1U);
    BOOST_TEST((st->state == ak::proto::AttachmentState::fenced));
    // Acknowledged: gone.
    auto after = rig.role->hold_reports({.ack = chunk->report_seq, .offset = 0});
    BOOST_REQUIRE(after.has_value());
    BOOST_TEST(after->total == 0U);
}

// ---- mirror migrations (kythira khold task 19) ---------------------------------

constexpr std::uint64_t khold_volume = 0x301;

// The khold end of a migration with the hold volume vol_one: its layout
// for this server, a mirror target in `phase` (none: the migration over).
// Its one member is never reached here.
auto khold_end(std::uint64_t epoch, ak::proto::MirrorPhase phase, bool attached)
    -> ak::proto::VolumeLayout {
    namespace proto = ak::proto;
    proto::VolumeLayout l;
    l.key_id = ak::test::controller_key;
    l.server_id = compute_id;
    l.volume_id = khold_volume;
    l.epoch = epoch;
    l.lineage_id = 9;
    l.capacity_blocks = net_volume.capacity_blocks;
    l.block_size = net_volume.block_size;
    l.stripe_unit = 64 * 1024;
    l.commit_rule = proto::CommitRule::all_in_sync;
    l.qos = {.iops = 100000, .mib_per_s = 10000, .burst_iops = 100000, .burst_mib = 10000};
    l.timings = {.member_deadline_ms = 1000, .election_min_ms = 1000, .resync_window_s = 900};
    proto::StripeGroup g{.group_id = khold_volume << 6U, .members = {}};
    proto::StorageEndpoint e{};
    e[10] = std::byte{0xFF};
    e[11] = std::byte{0xFF};
    e[12] = std::byte{127};
    e[15] = std::byte{1};
    g.members.push_back(
        {.server_id = 0x99, .endpoint = e, .port = 9, .kind = proto::MemberKind::data, .drive = 0});
    l.groups.push_back(g);
    if (attached) {
        l.attachments = {{.attachment_id = ak::test::net_attachment,
                          .server_id = compute_id,
                          .generation = 1,
                          .mode = proto::AttachMode::rw}};
    }
    if (phase != proto::MirrorPhase::none) {
        l.flags = proto::layout_flags::mirror_target;
        l.mirror = {proto::MirrorBackend::hold, phase, vol_one};
    }
    l.signature.fill(ak::test::good_sig);
    return l;
}

auto layout_frame(const ak::proto::VolumeLayout& l) -> std::vector<std::byte> {
    auto f = ak::proto::encode_volume_layout(l);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

// The attachment states the role reported since `ack`, by volume.
auto attachment_reports(blk::BlkRole& role, std::uint64_t& ack)
    -> std::vector<ak::proto::AttachmentStatus> {
    std::vector<ak::proto::AttachmentStatus> out;
    static_cast<void>(role.poll());
    for (;;) {
        auto chunk = role.hold_reports({.ack = ack, .offset = 0});
        BOOST_REQUIRE(chunk.has_value());
        if (chunk->total == 0U) {
            return out;
        }
        const auto rep = ak::proto::decode_report(chunk->chunk);
        BOOST_REQUIRE(rep.has_value());
        if (const auto* st = std::get_if<ak::proto::AttachmentStatus>(&rep->body)) {
            out.push_back(*st);
        }
        ack = chunk->report_seq;
    }
}

BOOST_AUTO_TEST_CASE(mirror_migration_follows_the_khold_layouts) {
    namespace proto = ak::proto;
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    BOOST_REQUIRE(attach_network(rig, fn0) == oar::Status::ok);
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    const auto plain = marker();
    auto w = g.post(RequestType::out, marker_sector, plain);
    BOOST_REQUIRE(g.wait(w));
    BOOST_TEST((g.status(w) == Status::ok));
    std::uint64_t ack = 0;
    BOOST_TEST(attachment_reports(*rig.role, ack).empty());

    // Prepare: nothing yet. Mirror: the role opens the khold target and
    // says so.
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(1, proto::MirrorPhase::prepare, true))) == oar::Status::ok));
    BOOST_TEST(attachment_reports(*rig.role, ack).empty());
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(2, proto::MirrorPhase::mirror, true))) == oar::Status::ok));
    auto states = attachment_reports(*rig.role, ack);
    BOOST_REQUIRE(states.size() == 1U);
    BOOST_TEST(states[0].volume_id == khold_volume);
    BOOST_TEST(states[0].attachment_id == ak::test::net_attachment);
    BOOST_TEST(states[0].generation == 1U);
    BOOST_TEST((states[0].state == proto::AttachmentState::mirroring));
    BOOST_TEST((rig.role->attached(fn0) == vol_one));
    // The copy phase keeps the mirror (no second target) and says so
    // again, for a controller leader that has not heard it.
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(3, proto::MirrorPhase::copy, true))) == oar::Status::ok));
    states = attachment_reports(*rig.role, ack);
    BOOST_REQUIRE(states.size() == 1U);
    BOOST_TEST(states[0].volume_id == khold_volume);
    BOOST_TEST((states[0].state == proto::AttachmentState::mirroring));
    BOOST_TEST((rig.role->attached(fn0) == vol_one));

    // A stop: the target's layout drops the flag and the attachment. The
    // guest's writes go to hold alone again (they would wait on the
    // unreachable target otherwise), and reads still come from hold.
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(4, proto::MirrorPhase::none, false))) == oar::Status::ok));
    BOOST_TEST((rig.role->attached(fn0) == vol_one));
    const auto again = marker();
    w = g.post(RequestType::out, marker_sector + 8, again);
    BOOST_REQUIRE(g.wait(w));
    BOOST_TEST((g.status(w) == Status::ok));
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());

    // A second migration, this time cut over: the target keeps the
    // attachment and becomes the slot's volume.
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(5, proto::MirrorPhase::mirror, true))) == oar::Status::ok));
    states = attachment_reports(*rig.role, ack);
    BOOST_REQUIRE(states.size() == 1U);
    BOOST_TEST((states[0].state == proto::AttachmentState::mirroring));
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(6, proto::MirrorPhase::none, true))) == oar::Status::ok));
    BOOST_TEST((rig.role->attached(fn0) == khold_volume));
    // A later hold config no longer touches the slot.
    BOOST_TEST((rig.role->replica_config(frame_of(net_config(compute_id, hold.port(), 2))) ==
                oar::Status::ok));
    BOOST_TEST((rig.role->attached(fn0) == khold_volume));
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
}

// A target that does not list the attachment (another server's, or not
// yet) is not opened.
BOOST_AUTO_TEST_CASE(mirror_target_must_list_the_attachment) {
    namespace proto = ak::proto;
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    BOOST_REQUIRE(attach_network(rig, fn0) == oar::Status::ok);
    std::uint64_t ack = 0;
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(1, proto::MirrorPhase::mirror, false))) == oar::Status::ok));
    BOOST_TEST(attachment_reports(*rig.role, ack).empty());
    // Listed at the next epoch: now it mirrors.
    BOOST_TEST((rig.role->volume_layout(layout_frame(
                    khold_end(2, proto::MirrorPhase::mirror, true))) == oar::Status::ok));
    BOOST_TEST(attachment_reports(*rig.role, ack).size() == 1U);
}

// The other direction, khold to hold: the khold source's own layout
// names the hold target, and decides the end.
BOOST_AUTO_TEST_CASE(mirror_plan_from_a_khold_source) {
    namespace proto = ak::proto;
    blk::NetworkConfigs nc{compute_id, ak::test::verify_good_sig};
    const blk::MirrorEnd source{proto::MirrorBackend::khold, khold_volume};
    const blk::MirrorEnd target{proto::MirrorBackend::hold, vol_one};
    auto src = khold_end(1, proto::MirrorPhase::none, true);
    nc.keep(src);
    BOOST_TEST(!nc.mirror_target(source, ak::test::net_attachment, 1).has_value());
    src = khold_end(2, proto::MirrorPhase::mirror, true);
    src.flags = proto::layout_flags::mirror_source;  // naming the hold target
    nc.keep(src);
    // The hold target's config is not here yet.
    BOOST_TEST(!nc.mirror_target(source, ak::test::net_attachment, 1).has_value());
    nc.keep(net_config(compute_id, 4430));
    BOOST_TEST((nc.mirror_target(source, ak::test::net_attachment, 1) == target));
    BOOST_TEST(!nc.mirror_target(source, ak::test::net_attachment, 2).has_value());
    BOOST_TEST((nc.mirror_outcome(source, target, ak::test::net_attachment, 1) ==
                blk::MirrorOutcome::mirroring));
    // Cut-over: the source drops its flag and the attachment.
    auto cut = khold_end(3, proto::MirrorPhase::none, false);
    nc.keep(cut);
    BOOST_TEST((nc.mirror_outcome(source, target, ak::test::net_attachment, 1) ==
                blk::MirrorOutcome::cut_over));
    // A stop instead: the flag goes, the attachment stays.
    nc.keep(khold_end(4, proto::MirrorPhase::none, true));
    BOOST_TEST((nc.mirror_outcome(source, target, ak::test::net_attachment, 1) ==
                blk::MirrorOutcome::stop));
}

BOOST_AUTO_TEST_CASE(network_volume_configs_must_be_signed_for_this_server) {
    ak::test::TestCa ca{"storage CA"};
    {
        Rig plain{false, std::nullopt, false};  // no controller keys: no network volumes
        BOOST_TEST((plain.role->replica_config(frame_of(net_config(compute_id, 4430))) ==
                    oar::Status::unsupported));
    }
    Rig rig{false, compute_tls(ca)};
    auto bad_sig = net_config(compute_id, 4430);
    bad_sig.signature[0] = std::byte{0};
    BOOST_TEST((rig.role->replica_config(frame_of(bad_sig)) == oar::Status::failed));
    BOOST_TEST((rig.role->replica_config(frame_of(net_config(hold_id, 4430))) ==
                oar::Status::failed));  // signed for another server
    BOOST_TEST((rig.role->replica_config(std::vector<std::byte>(12)) == oar::Status::bad_request));

    const auto prepare = [&](std::uint64_t attachment, std::uint32_t generation) {
        return rig.role->prepare_function(
            {.fn = fn0,
             .type = ak::helm::FunctionType::blk_fn,
             .vm_id = vm_one,
             .config = oar::BlkConfig{
                 .volume_id = vol_one, .attachment_id = attachment, .generation = generation}});
    };
    BOOST_TEST((prepare(net_attachment, 1) == oar::Status::failed));  // no config yet
    BOOST_REQUIRE(
        (rig.role->replica_config(frame_of(net_config(compute_id, 4430, 2))) == oar::Status::ok));
    BOOST_TEST((rig.role->replica_config(frame_of(net_config(compute_id, 4430, 1))) ==
                oar::Status::failed));                                    // stale
    BOOST_TEST((prepare(net_attachment, 2) == oar::Status::failed));      // wrong generation
    BOOST_TEST((prepare(net_attachment + 1, 1) == oar::Status::failed));  // unknown attachment
    BOOST_TEST(!rig.role->attached(fn0).has_value());
}

BOOST_AUTO_TEST_CASE(network_volume_waits_for_the_storage_certificate) {
    ak::test::TestCa ca{"storage CA"};
    Hold hold{ca};
    Rig rig;  // controller keys, but no storage certificate yet
    TempDir idir;
    auto identity = ak::tls::RoleIdentity::open({.key_path = idir.path / "storage.key",
                                                 .cert_path = idir.path / "storage.crt",
                                                 .ca_pem = ca.cert_pem(),
                                                 .server_id = compute_id,
                                                 .common_name = "oar-blk",
                                                 .addresses = {}});
    BOOST_REQUIRE(identity.has_value());
    ak::helm::RoleEnrollment enrollment{*identity, oar::Role::blk, ak::tls::Role::client,
                                        [&rig](const ak::tls::Config& cfg) {
                                            rig.role->set_storage_tls(cfg);
                                            return true;
                                        }};
    rig.role->set_enrollment(enrollment);

    const oar::PrepareFunction prep{
        .fn = fn0,
        .type = ak::helm::FunctionType::blk_fn,
        .vm_id = vm_one,
        .config =
            oar::BlkConfig{.volume_id = vol_one, .attachment_id = net_attachment, .generation = 1}};
    // Configs are taken (they only need the controller's key), but an
    // attachment waits for a certificate to present.
    BOOST_REQUIRE((rig.role->replica_config(frame_of(net_config(compute_id, hold.port()))) ==
                   oar::Status::ok));
    BOOST_TEST((rig.role->prepare_function(prep) == oar::Status::failed));

    auto asked = rig.role->cert_request();
    BOOST_REQUIRE(asked.has_value());
    BOOST_TEST((asked->role == oar::Role::blk));
    BOOST_REQUIRE(!asked->csr.empty());
    const std::vector<std::byte> csr{asked->csr.begin(), asked->csr.end()};
    // helm passes on whatever it is given; the role checks it.
    BOOST_TEST((rig.role->role_certificate(ca.sign_request(csr, server_san(hold_id))) ==
                oar::Status::failed));
    BOOST_TEST((rig.role->prepare_function(prep) == oar::Status::failed));
    BOOST_TEST((rig.role->role_certificate(ca.sign_request(csr, server_san(compute_id))) ==
                oar::Status::ok));
    BOOST_TEST(enrollment.stats().installed == 1U);
    BOOST_TEST(enrollment.stats().refused == 1U);
    BOOST_TEST(rig.role->cert_request().value().csr.empty());

    BOOST_REQUIRE((rig.role->prepare_function(prep) == oar::Status::ok));
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    const auto plain = marker();
    const auto w = g.post(RequestType::out, marker_sector, plain);
    BOOST_REQUIRE(g.wait(w));
    BOOST_TEST((g.status(w) == Status::ok));
    BOOST_TEST(g.read(marker_sector) == plain, boost::test_tools::per_element());
    BOOST_REQUIRE(rig.clean(fn0) == oar::Status::ok);
}

BOOST_AUTO_TEST_CASE(roles_without_enrollment_answer_unsupported) {
    Rig rig;
    BOOST_TEST((rig.role->cert_request().error() == oar::Status::unsupported));
    BOOST_TEST((rig.role->role_certificate(std::vector<std::byte>(4)) == oar::Status::unsupported));
}

BOOST_AUTO_TEST_CASE(network_volume_read_only_attachment_refuses_writes) {
    ak::test::TestCa ca{"storage CA"};
    const Hold hold{ca};
    Rig rig{false, compute_tls(ca)};
    BOOST_REQUIRE(
        (rig.role->replica_config(frame_of(net_config(
             compute_id, hold.port(), 1, ak::proto::AttachMode::ro))) == oar::Status::ok));
    BOOST_REQUIRE((rig.role->prepare_function(
                       {.fn = fn0,
                        .type = ak::helm::FunctionType::blk_fn,
                        .vm_id = vm_one,
                        .config = oar::BlkConfig{.volume_id = vol_one,
                                                 .attachment_id = net_attachment,
                                                 .generation = 1}}) == oar::Status::ok));
    rig.t0.flr();
    BOOST_REQUIRE(rig.deliver(fn0, vol_one) == oar::Status::ok);
    Guest g{rig.ram0, *rig.t0.served(), rig.role.get()};
    BOOST_REQUIRE(g.up());
    const auto w = g.post(RequestType::out, marker_sector, marker());
    BOOST_REQUIRE(g.wait(w));
    BOOST_TEST((g.status(w) != Status::ok));
    static_cast<void>(g.read(marker_sector));  // reads still work
}

BOOST_AUTO_TEST_SUITE_END()
