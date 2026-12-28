// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The storage VM's oar-blk role (.kiro/specs/storage-vm-nvme/ task 9,
// Requirement 6.2) driven as helm drives it: create a volume on a drive,
// prepare an NVMe function for its owner, deliver and drop the key, clean
// the function, delete the volume. Malloc bdevs stand in for the drives;
// the controllers listen on the vfio-user transport at each function's
// directory. A guest's I/O through a controller is volume_controller_test's.

#define BOOST_TEST_MODULE storage_role_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <spdk/nvmf.h>
#include <sys/socket.h>
#include <unistd.h>

#include "helm/oar_protocol.hpp"
#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/storage_role.hpp"
#include "oar/blk/volume_engine.hpp"
#include "proto/storage_vm_layout.hpp"
#include "hold_test_support.hpp"
#include "image_test_support.hpp"
#include "objstore/chunk_cache.hpp"
#include "objstore/fetcher.hpp"
#include "spdk_test_app.hpp"

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
namespace oar = ak::helm::oar;
namespace objstore = ak::objstore;
using oar::Status;
using Store = std::unique_ptr<sb::VolumeStore>;

namespace {

constexpr const char* config = R"({
  "subsystems": [
    {"subsystem": "bdev", "config": [
      {"method": "bdev_malloc_create",
       "params": {"name": "DriveA", "num_blocks": 16384, "block_size": 4096}},
      {"method": "bdev_malloc_create",
       "params": {"name": "DriveB", "num_blocks": 32768, "block_size": 4096}}
    ]},
    {"subsystem": "nvmf", "config": [
      {"method": "nvmf_create_transport", "params": {"trtype": "VFIOUSER"}},
      {"method": "nvmf_create_transport", "params": {"trtype": "TCP"}}
    ]}
  ]
})";

constexpr std::uint64_t owner = 0x1234;
constexpr std::uint64_t other_vm = 0x5678;
constexpr std::uint64_t vol_a = 0x0123456789abcdefULL;
constexpr std::uint64_t vol_b = 0x42;
constexpr std::uint64_t capacity_sectors = 16U * 1024U * 2U;  // 16 MiB
constexpr std::uint16_t functions = 4;
constexpr std::uint16_t image_store_id = 4;
constexpr std::string_view image_prefix = "images";

// A loopback TCP port nothing listens on now.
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

// Whether something listens on loopback `port`.
auto listening(std::uint16_t port) -> bool {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    const bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
    ::close(fd);
    return ok;
}

struct Global {
    std::unique_ptr<ak::test::SpdkApp> app = std::make_unique<ak::test::SpdkApp>(config);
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

auto init(const char* drive) -> Store {
    auto r = g->app->await<std::expected<Store, int>>([drive](auto finish) {
        sb::VolumeStore::init(drive, sb::default_cluster_bytes, std::move(finish));
    });
    BOOST_REQUIRE_MESSAGE(r.has_value(), "init " << drive);
    return std::move(*r);
}

// Steps the role sends to the app thread, through the test harness.
auto runner() -> sb::SpdkRun {
    return [](sb::SpdkStep step) {
        static_cast<void>(g->app->await<bool>(
            [s = std::move(step)](std::move_only_function<void(bool)> finish) mutable {
                s([f = std::move(finish)]() mutable { f(true); });
            }));
    };
}

struct Role {
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("ak-storage-role-" + std::to_string(::getpid()));
    // Image volumes' store, chunk cache and fetcher (with `images`).
    ak::test::MemoryStore store;
    std::unique_ptr<objstore::ChunkCache> cache;
    std::unique_ptr<objstore::Fetcher> fetcher;
    std::unique_ptr<sb::StorageRole> role;
    std::vector<std::byte> wrapped = std::vector<std::byte>(95, std::byte{0x5A});
    std::array<std::byte, ak::helm::volume_key_size> key{};

    std::uint16_t tcp_port{0};
    std::uint16_t iscsi_port{0};

    // With `tls`, network volumes too, as this (compute) server; with
    // `targets`, target functions on loopback.
    explicit Role(sb::StorageVmEndpoints* endpoints = nullptr,
                  std::optional<ak::tls::Config> tls = std::nullopt, bool images = false,
                  std::uint16_t targets = 0) {
        if (targets != 0) {
            tcp_port = free_port();
            iscsi_port = free_port();
        }
        blk::ImageSources sources{};
        if (images) {
            std::filesystem::create_directories(dir / "cache");
            auto c = objstore::ChunkCache::create(dir / "cache", std::uint64_t{16} << 20U);
            BOOST_REQUIRE(c.has_value());
            cache = std::move(*c);
            fetcher = objstore::Fetcher::create(store, {.workers = 2,
                                                        .deadline = std::chrono::milliseconds{2000},
                                                        .attempts = 2,
                                                        .backoff = std::chrono::milliseconds{1},
                                                        .max_queued_prefetch = 8});
            sources.stores[image_store_id] = {
                .store = &store, .fetcher = fetcher.get(), .prefix = std::string{image_prefix}};
            sources.cache = cache.get();
            sources.manifest_deadline = std::chrono::milliseconds{1000};
        }
        std::vector<Store> stores;
        stores.push_back(init("DriveA"));
        stores.push_back(init("DriveB"));
        const bool network = tls.has_value();
        role = sb::StorageRole::create(
            {.functions = functions,
             .function_dir = dir,
             .endpoints = endpoints,
             .server_id = network ? ak::test::compute_id : 0,
             .verify_config =
                 network ? blk::VerifyConfig{ak::test::verify_good_sig} : blk::VerifyConfig{},
             .storage_tls = std::move(tls),
             .initiator = {},
             .khold_initiator = {},
             .images = std::move(sources),
             .targets = targets,
             .target_address = targets != 0 ? "127.0.0.1" : "",
             .nvme_tcp_port = tcp_port,
             .iscsi_port = iscsi_port},
            std::move(stores), *g->worker, runner());
        BOOST_REQUIRE(role);
        for (std::size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<std::byte>(i + 1);
        }
    }
    Role(const Role&) = delete;
    auto operator=(const Role&) -> Role& = delete;
    Role(Role&&) = delete;
    auto operator=(Role&&) -> Role& = delete;
    ~Role() {
        role.reset();
        std::filesystem::remove_all(dir);
    }

    auto create(std::uint64_t volume) -> Status {
        return role->create_volume({.volume_id = volume,
                                    .owner_vm = owner,
                                    .capacity_sectors = capacity_sectors,
                                    .block_size = 4096,
                                    .wrapped_key = wrapped});
    }
    auto create_image(std::uint64_t volume, const objstore::ImageDigest& name,
                      std::uint16_t store_id = image_store_id) -> Status {
        return role->create_volume({.volume_id = volume,
                                    .owner_vm = owner,
                                    .capacity_sectors = capacity_sectors,
                                    .block_size = 4096,
                                    .wrapped_key = {},
                                    .image_store = store_id,
                                    .image_name = name});
    }
    auto prepare(std::uint16_t fn, std::uint64_t volume, std::uint64_t vm = owner,
                 std::optional<ak::proto::GuestBlockInterface> interface =
                     ak::proto::GuestBlockInterface::nvme) -> Status {
        return role->prepare_function(
            {.fn = fn,
             .type = ak::helm::FunctionType::blk_fn,
             .vm_id = vm,
             .config = oar::BlkConfig{.volume_id = volume, .interface = interface}});
    }
    auto deliver(std::uint16_t fn, std::uint64_t volume) -> Status {
        return role->deliver_key({.fn = fn, .volume_id = volume, .key = key, .image_key = {}});
    }
    auto clean(std::uint16_t fn) -> Status {
        return role->clean_function(
            {.fn = fn, .action = ak::helm::CleaningAction::drop_volume_key});
    }
    [[nodiscard]] auto socket(std::uint16_t fn) const -> std::filesystem::path {
        return sb::function_listener({.functions = functions,
                                      .function_dir = dir,
                                      .endpoints = nullptr,
                                      .server_id = 0,
                                      .verify_config = {},
                                      .storage_tls = {},
                                      .initiator = {},
                                      .khold_initiator = {},
                                      .images = {}},
                                     fn) /
               "cntrl";
    }
};

auto engine_of(std::uint64_t volume) -> bool {
    bool holds = false;
    g->app->run([&] {
        if (auto* ak = sb::AkBdev::find("ak-" + sb::volume_id_text(volume)); ak != nullptr) {
            holds = ak->engine().holds_key();
        }
    });
    return holds;
}

}  // namespace

BOOST_TEST_GLOBAL_FIXTURE(GlobalFixture);

BOOST_AUTO_TEST_CASE(app_starts) {
    BOOST_TEST_REQUIRE(g->app->ok());
    BOOST_TEST(sb::volume_id_text(vol_a) == "vol-00123456789abcdef");
    BOOST_TEST(sb::is_volume_id(sb::volume_id_text(vol_b)));
}

BOOST_AUTO_TEST_CASE(a_volume_from_create_to_delete) {
    BOOST_TEST_REQUIRE(g->app->ok());
    Role r;
    const auto inv = r.role->function_inventory();
    BOOST_TEST_REQUIRE(inv.has_value());
    BOOST_TEST((inv->role == oar::Role::blk));
    BOOST_TEST(inv->functions.size() == functions);

    BOOST_TEST((r.create(vol_a) == Status::ok));
    BOOST_TEST((r.create(vol_a) == Status::failed));  // never overwritten
    BOOST_TEST((r.role->volumes() == std::vector<std::uint64_t>{vol_a}));

    BOOST_TEST((r.prepare(1, vol_a) == Status::ok));
    // No controller before its key (Requirement 7.3).
    BOOST_TEST(!std::filesystem::exists(r.socket(1)));
    BOOST_TEST((r.prepare(2, vol_a) == Status::busy));  // one function per volume
    BOOST_TEST((r.prepare(1, vol_a) == Status::busy));
    BOOST_TEST(!engine_of(vol_a));
    BOOST_TEST((r.deliver(1, vol_a) == Status::ok));
    BOOST_TEST(engine_of(vol_a));
    BOOST_TEST(std::filesystem::exists(r.socket(1)));
    BOOST_TEST((r.deliver(2, vol_a) == Status::busy));  // not prepared
    BOOST_TEST((r.role->drop_key({.fn = 1, .volume_id = vol_a}) == Status::ok));
    BOOST_TEST(!engine_of(vol_a));

    BOOST_TEST((r.clean(1) == Status::ok));
    BOOST_TEST(!std::filesystem::exists(r.socket(1)));
    // Cleaned, the volume opens again at once.
    BOOST_TEST((r.prepare(3, vol_a) == Status::ok));
    BOOST_TEST((r.clean(3) == Status::ok));

    BOOST_TEST((r.role->delete_volume({.volume_id = vol_a}) == Status::ok));
    BOOST_TEST(r.role->volumes().empty());
    BOOST_TEST((r.prepare(1, vol_a) == Status::failed));
}

BOOST_AUTO_TEST_CASE(refusals) {
    BOOST_TEST_REQUIRE(g->app->ok());
    Role r;
    BOOST_TEST((r.create(vol_b) == Status::ok));
    BOOST_TEST((r.prepare(functions, vol_b) == Status::unknown_function));
    BOOST_TEST((r.prepare(0, vol_b, other_vm) == Status::failed));  // another VM's volume
    // virtio-blk, named or not, needs the storage VM's endpoints.
    BOOST_TEST((r.prepare(0, vol_b, owner, ak::proto::GuestBlockInterface::virtio_blk) ==
                Status::unsupported));
    BOOST_TEST((r.prepare(0, vol_b, owner, std::nullopt) == Status::unsupported));
    BOOST_TEST((r.role->prepare_function({.fn = 0,
                                          .type = ak::helm::FunctionType::nic_vf,
                                          .vm_id = owner,
                                          .config = oar::BlkConfig{.volume_id = vol_b}}) ==
                Status::wrong_type));
    BOOST_TEST((r.role->create_volume({.volume_id = 7,
                                       .owner_vm = owner,
                                       .capacity_sectors = capacity_sectors,
                                       .block_size = 4096,
                                       .wrapped_key = r.wrapped,
                                       .image_store = 2}) == Status::unsupported));  // no images
    // The failed prepares left nothing open: the owner's goes through.
    BOOST_TEST((r.prepare(0, vol_b) == Status::ok));
    // Deleting an attached volume closes its function first.
    BOOST_TEST((r.role->delete_volume({.volume_id = vol_b}) == Status::ok));
    BOOST_TEST(!std::filesystem::exists(r.socket(0)));
    BOOST_TEST((r.deliver(0, vol_b) == Status::busy));
}

// In the storage VM the listeners come from StorageVmEndpoints: the
// doorbell page as BAR0's (NVMe) or BAR4's (virtio-blk) memory, and the
// function's windows released with the controller.
BOOST_AUTO_TEST_CASE(endpoints_place_the_listeners) {
    BOOST_TEST_REQUIRE(g->app->ok());
    const auto root = std::filesystem::temp_directory_path() /
                      ("ak-storage-role-sv-" + std::to_string(::getpid()));
    auto e = sb::StorageVmEndpoints::create(
        {.pci_root = root / "pci", .notify_fd = -1, .vsock = false, .socket_dir = root, .log = {}});
    BOOST_TEST_REQUIRE(e != nullptr);
    for (std::uint16_t f = 0; f < functions; ++f) {
        std::filesystem::create_directories(root / ("fn-" + std::to_string(f)));
        std::filesystem::create_directories(e->doorbell_path(f).parent_path());
        std::ofstream{e->doorbell_path(f)}.close();
        std::filesystem::resize_file(e->doorbell_path(f), ak::proto::storage_vm_doorbell_size);
    }
    {
        Role r{e.get()};
        BOOST_TEST((r.create(vol_a) == Status::ok));
        BOOST_TEST((r.prepare(2, vol_a) == Status::ok));
        BOOST_TEST(!std::filesystem::exists(root / "fn-2" / "cntrl"));
        BOOST_TEST((r.deliver(2, vol_a) == Status::ok));
        BOOST_TEST(std::filesystem::exists(root / "fn-2" / "cntrl"));
        BOOST_TEST(!std::filesystem::exists(root / "fn-2" / "bar0"));
        BOOST_TEST((r.clean(2) == Status::ok));
        BOOST_TEST(!std::filesystem::exists(root / "fn-2" / "cntrl"));
        // virtio-blk: SPDK's endpoint, its socket under virtio/, and BAR4's
        // memory the doorbell page (no file of SPDK's).
        BOOST_TEST(
            (r.prepare(3, vol_a, owner, ak::proto::GuestBlockInterface::virtio_blk) == Status::ok));
        BOOST_TEST(!std::filesystem::exists(root / "virtio" / "fn-3"));
        BOOST_TEST((r.deliver(3, vol_a) == Status::ok));
        BOOST_TEST(std::filesystem::exists(root / "virtio" / "fn-3"));
        BOOST_TEST(!std::filesystem::exists(root / "virtio" / "fn-3_bar4"));
        BOOST_TEST((r.clean(3) == Status::ok));
        BOOST_TEST(!std::filesystem::exists(root / "virtio" / "fn-3"));
        BOOST_TEST((r.role->delete_volume({.volume_id = vol_a}) == Status::ok));
    }
    e.reset();
    std::filesystem::remove_all(root);
}

// ---- network volumes (task 10, Requirement 5.3) ---------------------------

namespace {

constexpr std::uint64_t vol_net = 0x301;
constexpr std::uint64_t net_blocks = 4096;  // 2 MiB of 512-byte blocks
constexpr ak::test::NetVolume net_volume{
    .volume_id = vol_net, .capacity_blocks = net_blocks, .block_size = 512};

auto prepare_net(Role& r, std::uint16_t fn) -> Status {
    return r.role->prepare_function(
        {.fn = fn,
         .type = ak::helm::FunctionType::blk_fn,
         .vm_id = owner,
         .config = oar::BlkConfig{.volume_id = vol_net,
                                  .attachment_id = ak::test::net_attachment,
                                  .generation = 1,
                                  .interface = ak::proto::GuestBlockInterface::nvme}});
}

// One request through the volume's AK bdev engine, as the NVMe target
// would submit it.
auto io(std::uint64_t volume, blk::IoType type, std::uint64_t block, std::vector<std::byte>& buf,
        std::size_t block_size = 512) -> blk::IoStatus {
    sb::AkBdev* ak = nullptr;
    g->app->run([&] { ak = sb::AkBdev::find("ak-" + sb::volume_id_text(volume)); });
    BOOST_REQUIRE(ak != nullptr);
    std::promise<blk::IoStatus> done;
    auto f = done.get_future();
    ak->engine().submit({.type = type,
                         .offset_blocks = block,
                         .num_blocks = buf.size() / block_size,
                         .iov = {{.iov_base = buf.data(), .iov_len = buf.size()}},
                         .done = [&done](blk::IoStatus st) { done.set_value(st); }});
    return f.get();
}

auto bdev_blocks(std::uint64_t volume) -> std::uint64_t {
    std::uint64_t n = 0;
    g->app->run([&] {
        if (auto* ak = sb::AkBdev::find("ak-" + sb::volume_id_text(volume)); ak != nullptr) {
            n = spdk_bdev_get_num_blocks(ak->bdev());
        }
    });
    return n;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_hold_network_volume_behind_an_nvme_controller) {
    BOOST_TEST_REQUIRE(g->app->ok());
    ak::test::TestCa ca{"storage CA"};
    ak::test::TestHold hold{ca, net_volume};
    Role r{nullptr, ak::test::compute_tls(ca)};
    const auto cfg = [&](std::uint64_t epoch) {
        return ak::test::frame_of(
            ak::test::net_config(net_volume, ak::test::compute_id, hold.port(), epoch));
    };

    // The config first; the attachment then opens a session to the hold.
    BOOST_TEST((prepare_net(r, 0) == Status::failed));
    BOOST_TEST((r.role->replica_config(cfg(1)) == Status::ok));
    BOOST_TEST((prepare_net(r, 0) == Status::ok));
    BOOST_TEST(!std::filesystem::exists(r.socket(0)));  // until the key
    BOOST_TEST(bdev_blocks(vol_net) == net_blocks);
    BOOST_TEST((prepare_net(r, 1) == Status::busy));  // one function per volume

    // Nothing reaches the hold before the key; then plaintext round-trips
    // and the hold holds ciphertext only (the engine encrypts).
    std::vector<std::byte> plain(4096);
    for (std::size_t i = 0; i < plain.size(); ++i) {
        plain[i] = static_cast<std::byte>(i * 7 + 3);
    }
    auto buf = plain;
    BOOST_TEST((io(vol_net, blk::IoType::write, 8, buf) == blk::IoStatus::no_key));
    BOOST_TEST((r.deliver(0, vol_net) == Status::ok));
    BOOST_TEST(std::filesystem::exists(r.socket(0)));
    BOOST_TEST((io(vol_net, blk::IoType::write, 8, buf) == blk::IoStatus::ok));
    std::vector<std::byte> back(4096);
    BOOST_TEST((io(vol_net, blk::IoType::read, 8, back) == blk::IoStatus::ok));
    BOOST_TEST((back == plain));

    // A new epoch re-routes the live attachment; a larger capacity grows
    // the bdev (the target tells the guest).
    auto grown = ak::test::net_config(net_volume, ak::test::hold_id, hold.port(), 2);
    grown.capacity_blocks = 2 * net_blocks;
    BOOST_REQUIRE(hold.apply(grown));
    grown.server_id = ak::test::compute_id;
    BOOST_TEST((r.role->replica_config(ak::test::frame_of(grown)) == Status::ok));
    BOOST_TEST(bdev_blocks(vol_net) == 2 * net_blocks);
    std::vector<std::byte> tail(512);
    BOOST_TEST((io(vol_net, blk::IoType::read, 2 * net_blocks - 1, tail) == blk::IoStatus::ok));
    BOOST_TEST((io(vol_net, blk::IoType::read, 8, back) == blk::IoStatus::ok));
    BOOST_TEST((back == plain));
    // An older epoch is refused and changes nothing.
    BOOST_TEST((r.role->replica_config(cfg(1)) == Status::failed));

    // No faults so far: an empty report read.
    const auto reports = r.role->hold_reports({.ack = 0, .offset = 0});
    BOOST_TEST_REQUIRE(reports.has_value());
    BOOST_TEST(reports->total == 0U);

    BOOST_TEST((r.clean(0) == Status::ok));
    BOOST_TEST(!std::filesystem::exists(r.socket(0)));
    // The volume is the controller's, not on a drive: nothing to list.
    BOOST_TEST(r.role->volumes().empty());
}

BOOST_AUTO_TEST_CASE(network_volume_refusals) {
    BOOST_TEST_REQUIRE(g->app->ok());
    ak::test::TestCa ca{"storage CA"};
    const auto frame =
        ak::test::frame_of(ak::test::net_config(net_volume, ak::test::compute_id, 1));
    {
        Role none;  // no controller keys: no network volumes
        BOOST_TEST((none.role->replica_config(frame) == Status::unsupported));
        BOOST_TEST((prepare_net(none, 0) == Status::unsupported));
        BOOST_TEST((none.role->cert_request().error() == Status::unsupported));
    }
    Role r{nullptr, ak::test::compute_tls(ca)};
    // Another server's, a bad signature, an undecodable frame.
    BOOST_TEST((r.role->replica_config(ak::test::frame_of(
                    ak::test::net_config(net_volume, ak::test::hold_id, 1))) == Status::failed));
    auto forged = ak::test::net_config(net_volume, ak::test::compute_id, 1);
    forged.signature.fill(std::byte{0});
    BOOST_TEST((r.role->replica_config(ak::test::frame_of(forged)) == Status::failed));
    BOOST_TEST((r.role->replica_config(std::span{frame}.first(8)) == Status::bad_request));
    // Kept, but an attachment of another generation is not this one.
    BOOST_TEST((r.role->replica_config(frame) == Status::ok));
    BOOST_TEST((r.role->prepare_function(
                    {.fn = 0,
                     .type = ak::helm::FunctionType::blk_fn,
                     .vm_id = owner,
                     .config = oar::BlkConfig{
                         .volume_id = vol_net,
                         .attachment_id = ak::test::net_attachment,
                         .generation = 2,
                         .interface = ak::proto::GuestBlockInterface::nvme}}) == Status::failed));
}

// ---- image volumes (task 10c) ----------------------------------------------

namespace {

constexpr std::uint64_t vol_img = 0x501;
constexpr std::size_t img_block = 4096;
constexpr std::uint64_t image_blocks = 24;  // 96 KiB: a 64 KiB chunk and a 32 KiB tail
constexpr std::uint64_t far_block = 1000;   // past the image: zeros

auto image_raw() -> std::vector<std::byte> {
    std::vector<std::byte> raw(image_blocks * img_block);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<std::byte>((i / img_block) + 1);
    }
    return raw;
}

auto read_block(std::uint64_t volume, std::uint64_t block) -> std::vector<std::byte> {
    std::vector<std::byte> buf(img_block);
    BOOST_TEST((io(volume, blk::IoType::read, block, buf, img_block) == blk::IoStatus::ok));
    return buf;
}

auto image_block(std::uint64_t block) -> std::vector<std::byte> {
    return std::vector<std::byte>(img_block, static_cast<std::byte>(block + 1));
}

}  // namespace

BOOST_AUTO_TEST_CASE(an_image_volume_with_its_overlay_on_the_drive) {
    BOOST_TEST_REQUIRE(g->app->ok());
    Role r{nullptr, std::nullopt, true};
    const auto name = ak::test::publish_image(r.store, image_prefix, image_raw(), img_block);
    BOOST_TEST((r.create_image(vol_img, name) == Status::ok));
    BOOST_TEST((r.create_image(vol_img, name) == Status::failed));        // never overwritten
    BOOST_TEST((r.create_image(vol_b, name, 9) == Status::unsupported));  // no such store
    BOOST_TEST((r.role->volumes() == std::vector<std::uint64_t>{vol_img}));

    BOOST_TEST((r.prepare(0, vol_img, other_vm) == Status::failed));  // not the owner
    BOOST_REQUIRE(r.prepare(0, vol_img) == Status::ok);
    BOOST_TEST((r.prepare(1, vol_img) == Status::busy));
    // A plain image takes no image key.
    const std::array<std::byte, 64> k_img_bytes{};
    const blk::XtsKey k_img{k_img_bytes};
    BOOST_TEST(
        (r.role->deliver_key({.fn = 0, .volume_id = vol_img, .key = r.key, .image_key = k_img}) ==
         Status::failed));
    BOOST_TEST(!engine_of(vol_img));
    BOOST_REQUIRE(r.deliver(0, vol_img) == Status::ok);
    BOOST_TEST(engine_of(vol_img));

    BOOST_TEST((read_block(vol_img, 3) == image_block(3)));
    BOOST_TEST((read_block(vol_img, 20) == image_block(20)));
    BOOST_TEST((read_block(vol_img, far_block) == std::vector<std::byte>(img_block)));
    // Writes land in the overlay on the drive and read back.
    auto mine = std::vector<std::byte>(img_block, std::byte{0xEE});
    BOOST_TEST((io(vol_img, blk::IoType::write, 3, mine, img_block) == blk::IoStatus::ok));
    BOOST_TEST((io(vol_img, blk::IoType::write, far_block, mine, img_block) == blk::IoStatus::ok));
    BOOST_TEST((read_block(vol_img, 3) == mine));
    BOOST_TEST((read_block(vol_img, far_block) == mine));

    // drop_key takes the overlay with the key: the image is as it was.
    BOOST_TEST((r.role->drop_key({.fn = 0, .volume_id = vol_img}) == Status::ok));
    BOOST_TEST(!engine_of(vol_img));
    BOOST_REQUIRE(r.deliver(0, vol_img) == Status::ok);
    BOOST_TEST((read_block(vol_img, 3) == image_block(3)));
    BOOST_TEST((read_block(vol_img, far_block) == std::vector<std::byte>(img_block)));

    // So does cleaning, and the next attachment starts from the image.
    BOOST_TEST((io(vol_img, blk::IoType::write, 3, mine, img_block) == blk::IoStatus::ok));
    BOOST_TEST((r.clean(0) == Status::ok));
    BOOST_REQUIRE(r.prepare(1, vol_img) == Status::ok);
    BOOST_REQUIRE(r.deliver(1, vol_img) == Status::ok);
    BOOST_TEST((read_block(vol_img, 3) == image_block(3)));
    BOOST_TEST((io(vol_img, blk::IoType::write, 5, mine, img_block) == blk::IoStatus::ok));

    // A local volume beside it on the same drives.
    BOOST_TEST((r.create(vol_a) == Status::ok));
    BOOST_TEST((r.prepare(2, vol_a) == Status::ok));
    BOOST_TEST((r.deliver(2, vol_a) == Status::ok));
    BOOST_TEST(
        (r.role->deliver_key({.fn = 2, .volume_id = vol_a, .key = r.key, .image_key = k_img}) ==
         Status::failed));  // a local volume takes no image key
    BOOST_TEST((r.clean(2) == Status::ok));
    BOOST_TEST((r.role->delete_volume({.volume_id = vol_a}) == Status::ok));

    // Deleting the attached image volume closes its function first.
    BOOST_TEST((r.role->delete_volume({.volume_id = vol_img}) == Status::ok));
    BOOST_TEST(r.role->volumes().empty());
    BOOST_TEST((r.deliver(1, vol_img) == Status::busy));
}

BOOST_AUTO_TEST_CASE(an_image_volume_whose_image_is_gone) {
    BOOST_TEST_REQUIRE(g->app->ok());
    Role r{nullptr, std::nullopt, true};
    objstore::ImageDigest missing{};
    missing.fill(std::byte{7});
    BOOST_TEST((r.create_image(vol_img, missing) == Status::ok));  // checked on attach
    BOOST_TEST((r.prepare(0, vol_img) == Status::failed));
    // The failed prepare closed the volume again.
    BOOST_TEST((r.prepare(0, vol_img) == Status::failed));
    BOOST_TEST((r.role->delete_volume({.volume_id = vol_img}) == Status::ok));
}

// Task 17: target functions serve NVMe/TCP and iSCSI attachments on the
// storage target address, keyed and authenticated per attachment. The
// protocol a guest speaks to them is volume_controller_test's and
// iscsi_target_test's; this is helm's sequence against the role.
namespace {

constexpr std::string_view host_nqn = "nqn.2026-12.org.example:guest-a";
constexpr std::string_view dhchap = "DHHC-1:00:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWaeTKcl:";
constexpr std::string_view iqn = "iqn.2026-12.org.bit63.kythira:guest-a";
constexpr std::string_view chap = "5d0c7e2b9a41f3868c1e4b70a9d2f615";
constexpr auto t0 = static_cast<std::uint16_t>(oar::target_function_bit | 0U);
constexpr auto t1 = static_cast<std::uint16_t>(oar::target_function_bit | 1U);

auto tcp_access(std::uint16_t fn) -> oar::TargetAccess {
    return {.fn = fn,
            .interface = ak::proto::GuestBlockInterface::nvme_tcp,
            .name = host_nqn,
            .secret = dhchap};
}
auto iscsi_access(std::uint16_t fn) -> oar::TargetAccess {
    return {.fn = fn,
            .interface = ak::proto::GuestBlockInterface::iscsi,
            .name = iqn,
            .user = "guest-a",
            .secret = chap};
}

// The NVMe-oF subsystem of `volume`, if up, and whether `host` may connect.
auto subsystem(std::uint64_t volume, std::string_view host) -> std::optional<bool> {
    std::optional<bool> out;
    g->app->run([&] {
        auto* tgt = spdk_nvmf_get_tgt(nullptr);
        const auto nqn = sb::volume_nqn(sb::volume_id_text(volume));
        if (auto* sub = spdk_nvmf_tgt_find_subsystem(tgt, nqn.c_str()); sub != nullptr) {
            out = spdk_nvmf_subsystem_host_allowed(sub, std::string{host}.c_str());
        }
    });
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(target_functions_serve_nvme_tcp_and_iscsi) {
    BOOST_TEST_REQUIRE(g->app->ok());
    Role r{nullptr, std::nullopt, false, 2};
    using I = ak::proto::GuestBlockInterface;
    BOOST_TEST((r.create(vol_a) == Status::ok));
    BOOST_TEST((r.create(vol_b) == Status::ok));

    // NVMe/TCP: nobody may log in before target_access, so the key is refused.
    BOOST_TEST((r.prepare(t0, vol_a, owner, I::nvme_tcp) == Status::ok));
    BOOST_TEST((r.deliver(t0, vol_a) == Status::failed));
    BOOST_TEST(!engine_of(vol_a));
    BOOST_TEST(!subsystem(vol_a, host_nqn).has_value());
    BOOST_TEST((r.role->target_access(iscsi_access(t0)) == Status::wrong_type));
    BOOST_TEST((r.role->target_access(tcp_access(t0)) == Status::ok));
    BOOST_TEST((r.deliver(t0, vol_a) == Status::ok));
    BOOST_TEST(engine_of(vol_a));
    BOOST_TEST((subsystem(vol_a, host_nqn) == std::optional{true}));
    BOOST_TEST((subsystem(vol_a, "nqn.2026-12.org.example:guest-b") == std::optional{false}));
    BOOST_TEST(listening(r.tcp_port));
    // Up: who may log in is fixed.
    BOOST_TEST((r.role->target_access(tcp_access(t0)) == Status::busy));

    // iSCSI on the next target function, behind the role's portal.
    BOOST_TEST(!listening(r.iscsi_port));
    BOOST_TEST((r.prepare(t1, vol_b, owner, I::iscsi) == Status::ok));
    BOOST_TEST((r.role->target_access(iscsi_access(t1)) == Status::ok));
    BOOST_TEST((r.deliver(t1, vol_b) == Status::ok));
    BOOST_TEST(listening(r.iscsi_port));

    // The volume is attached once, through one interface (Requirement 14.1).
    BOOST_TEST((r.prepare(0, vol_a) == Status::busy));

    // Cleaning takes each target down with its key and secrets.
    BOOST_TEST((r.clean(t0) == Status::ok));
    BOOST_TEST(!subsystem(vol_a, host_nqn).has_value());
    BOOST_TEST(!engine_of(vol_a));
    BOOST_TEST((r.clean(t1) == Status::ok));
    BOOST_TEST(!engine_of(vol_b));
    BOOST_TEST((r.role->target_access(tcp_access(t0)) == Status::failed));  // not prepared
    // And the volume is free for an emulated function again.
    BOOST_TEST((r.prepare(0, vol_a) == Status::ok));
    BOOST_TEST((r.clean(0) == Status::ok));
}

BOOST_AUTO_TEST_CASE(target_function_refusals) {
    BOOST_TEST_REQUIRE(g->app->ok());
    using I = ak::proto::GuestBlockInterface;
    {
        Role r{nullptr, std::nullopt, false, 2};
        BOOST_TEST((r.create(vol_a) == Status::ok));
        // Network interfaces only on target functions, and the reverse.
        BOOST_TEST((r.prepare(0, vol_a, owner, I::nvme_tcp) == Status::unsupported));
        BOOST_TEST((r.prepare(0, vol_a, owner, I::iscsi) == Status::unsupported));
        BOOST_TEST((r.prepare(t0, vol_a, owner, I::nvme) == Status::unsupported));
        BOOST_TEST((r.prepare(t0, vol_a, owner, std::nullopt) == Status::unsupported));
        const auto t2 = static_cast<std::uint16_t>(oar::target_function_bit | 2U);
        BOOST_TEST((r.prepare(t2, vol_a, owner, I::nvme_tcp) == Status::unknown_function));
        BOOST_TEST((r.role->target_access(tcp_access(t2)) == Status::unknown_function));
        BOOST_TEST((r.role->target_access(tcp_access(t0)) == Status::failed));  // not prepared
        BOOST_TEST((r.prepare(t0, vol_a, other_vm, I::nvme_tcp) == Status::failed));
        // In the inventory after the emulated functions, so helm's pool
        // tracks them.
        const auto inv = r.role->function_inventory().value();
        BOOST_TEST_REQUIRE(inv.functions.size() == std::size_t{functions} + 2);
        BOOST_TEST(inv.functions[functions].fn == t0);
        BOOST_TEST(inv.functions[functions + 1].fn == t0 + 1);
        BOOST_TEST((inv.functions[functions + 1].type == ak::helm::FunctionType::blk_fn));
    }
    // A role without the storage target has no target functions.
    Role plain;
    BOOST_TEST((plain.create(vol_a) == Status::ok));
    BOOST_TEST((plain.prepare(t0, vol_a, owner, I::nvme_tcp) == Status::unknown_function));
    BOOST_TEST((plain.role->target_access(tcp_access(t0)) == Status::unknown_function));
}
