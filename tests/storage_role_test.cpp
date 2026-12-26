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
#include <memory>
#include <string>
#include <vector>

#include <unistd.h>

#include "helm/oar_protocol.hpp"
#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/storage_role.hpp"
#include "oar/blk/volume_engine.hpp"
#include "proto/storage_vm_layout.hpp"
#include "spdk_test_app.hpp"

namespace blk = ak::oar::blk;
namespace sb = ak::oar::blk::spdk;
namespace oar = ak::helm::oar;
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
      {"method": "nvmf_create_transport", "params": {"trtype": "VFIOUSER"}}
    ]}
  ]
})";

constexpr std::uint64_t owner = 0x1234;
constexpr std::uint64_t other_vm = 0x5678;
constexpr std::uint64_t vol_a = 0x0123456789abcdefULL;
constexpr std::uint64_t vol_b = 0x42;
constexpr std::uint64_t capacity_sectors = 16U * 1024U * 2U;  // 16 MiB
constexpr std::uint16_t functions = 4;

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
    std::unique_ptr<sb::StorageRole> role;
    std::vector<std::byte> wrapped = std::vector<std::byte>(95, std::byte{0x5A});
    std::array<std::byte, ak::helm::volume_key_size> key{};

    explicit Role(sb::StorageVmEndpoints* endpoints = nullptr) {
        std::vector<Store> stores;
        stores.push_back(init("DriveA"));
        stores.push_back(init("DriveB"));
        role = sb::StorageRole::create(
            {.functions = functions, .function_dir = dir, .endpoints = endpoints},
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
        return sb::function_listener({.functions = functions, .function_dir = dir}, fn) / "cntrl";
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
    BOOST_TEST(std::filesystem::exists(r.socket(1)));
    BOOST_TEST((r.prepare(2, vol_a) == Status::busy));  // one function per volume
    BOOST_TEST((r.prepare(1, vol_a) == Status::busy));
    BOOST_TEST(!engine_of(vol_a));
    BOOST_TEST((r.deliver(1, vol_a) == Status::ok));
    BOOST_TEST(engine_of(vol_a));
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
                                       .image_store = 2}) == Status::unsupported));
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
        {.pci_root = root / "pci", .notify_fd = -1, .vsock = false, .socket_dir = root});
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
        BOOST_TEST(std::filesystem::exists(root / "fn-2" / "cntrl"));
        BOOST_TEST(!std::filesystem::exists(root / "fn-2" / "bar0"));
        BOOST_TEST((r.clean(2) == Status::ok));
        BOOST_TEST(!std::filesystem::exists(root / "fn-2" / "cntrl"));
        // virtio-blk: SPDK's endpoint, its socket under virtio/, and BAR4's
        // memory the doorbell page (no file of SPDK's).
        BOOST_TEST(
            (r.prepare(3, vol_a, owner, ak::proto::GuestBlockInterface::virtio_blk) == Status::ok));
        BOOST_TEST(std::filesystem::exists(root / "virtio" / "fn-3"));
        BOOST_TEST(!std::filesystem::exists(root / "virtio" / "fn-3_bar4"));
        BOOST_TEST((r.deliver(3, vol_a) == Status::ok));
        BOOST_TEST((r.clean(3) == Status::ok));
        BOOST_TEST(!std::filesystem::exists(root / "virtio" / "fn-3"));
        BOOST_TEST((r.role->delete_volume({.volume_id = vol_a}) == Status::ok));
    }
    e.reset();
    std::filesystem::remove_all(root);
}
