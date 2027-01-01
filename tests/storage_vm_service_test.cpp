// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 9: the storage VM's oar-blk as
// ak-storage-vm runs it. helm's side is OarLink over a VsockBinding on a
// Unix stream (the same VsockLink frames hull joins to vsock port 2050);
// the drives are malloc bdevs; the controllers listen on Unix sockets,
// since sandboxes have no vsock loopback.

#define BOOST_TEST_MODULE storage_vm_service_test
#include <boost/test/unit_test.hpp>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "helm/mctp.hpp"
#include "helm/oar_link.hpp"
#include "helm/vsock_binding.hpp"
#include "helm/vsock_link.hpp"
#include "oar/blk/spdk/storage_vm_service.hpp"
#include "proto/storage_vm_layout.hpp"
#include "spdk_test_app.hpp"

namespace sb = ak::oar::blk::spdk;
namespace oar = ak::helm::oar;
namespace fs = std::filesystem;

namespace {

constexpr const char* config = R"({
  "subsystems": [
    {"subsystem": "bdev", "config": [
      {"method": "bdev_malloc_create",
       "params": {"name": "DriveA", "num_blocks": 16384, "block_size": 4096}},
      {"method": "bdev_malloc_create",
       "params": {"name": "Blank", "num_blocks": 8192, "block_size": 4096}},
      {"method": "bdev_malloc_create",
       "params": {"name": "Fresh", "num_blocks": 8192, "block_size": 4096}}
    ]}
  ]
})";

constexpr std::uint16_t functions = 2;
constexpr std::uint64_t owner = 0x77;
constexpr std::uint64_t volume = 0xabc;

auto app() -> ak::test::SpdkApp& {
    static ak::test::SpdkApp a{config};
    return a;
}

auto app_thread() -> spdk_thread* {
    spdk_thread* t = nullptr;
    app().run([&] { t = spdk_get_thread(); });
    return t;
}

constexpr ak::helm::LinkAddress role_address{
    .local_addr = 0x21, .peer_addr = 0x10, .local_eid = 0x31, .peer_eid = 0x08};

struct Dirs {
    fs::path root = fs::temp_directory_path() / ("ak-sv-service-" + std::to_string(::getpid()));
    Dirs() {
        fs::remove_all(root);
        for (std::uint16_t f = 0; f < functions; ++f) {
            fs::create_directories(root / "sock" / ("fn-" + std::to_string(f)));
            const auto slot = ak::proto::storage_vm_doorbell_slot(f);
            const auto db =
                root / "pci" / sb::pci_device_name(slot.segment, slot.device) / "resource2";
            fs::create_directories(db.parent_path());
            std::ofstream{db}.close();
            fs::resize_file(db, ak::proto::storage_vm_doorbell_size);
        }
    }
    Dirs(const Dirs&) = delete;
    auto operator=(const Dirs&) -> Dirs& = delete;
    Dirs(Dirs&&) = delete;
    auto operator=(Dirs&&) -> Dirs& = delete;
    ~Dirs() { fs::remove_all(root); }

    [[nodiscard]] auto service_config(std::vector<std::string> drives,
                                      std::vector<std::string> format) const
        -> sb::StorageVmServiceConfig {
        return {
            .functions = functions,
            .queue_cap = sb::default_queue_cap,
            .drives = std::move(drives),
            .format_drives = std::move(format),
            .found_drives = {},
            .endpoints = {.pci_root = root / "pci",
                          .notify_fd = -1,
                          .vsock = false,
                          .socket_dir = root / "sock",
                          .log = {}},
            .link = {.address = role_address, .mtu = ak::helm::mctp::baseline_mtu, .timeout = {}},
            .server_id = 0,
            .verify_config = {},
            .identity = nullptr};
    }
};

auto unix_listener(const fs::path& path) -> int {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        throw std::runtime_error("socket(AF_UNIX) failed");
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    BOOST_REQUIRE(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    BOOST_REQUIRE(::listen(fd, 1) == 0);
    return fd;
}

// The service serving on its own thread while the test is helm.
struct Serving {
    std::unique_ptr<sb::StorageVmService> service;
    fs::path path;
    int listener{-1};
    std::atomic<bool> stop{false};
    std::thread thread;

    Serving(std::unique_ptr<sb::StorageVmService> s, fs::path p)
        : service{std::move(s)}, path{std::move(p)}, listener{unix_listener(path)} {
        thread = std::thread{[this] { service->serve(listener, stop, {}); }};
    }
    Serving(const Serving&) = delete;
    auto operator=(const Serving&) -> Serving& = delete;
    Serving(Serving&&) = delete;
    auto operator=(Serving&&) -> Serving& = delete;
    ~Serving() {
        stop.store(true);
        thread.join();
        ::close(listener);
        fs::remove(path);
    }

    [[nodiscard]] auto helm() const -> std::unique_ptr<ak::helm::VsockBinding> {
        auto link = ak::helm::VsockLink::connect_unix(path, ak::helm::mctp::max_packet_size);
        BOOST_REQUIRE(link.has_value());
        return std::make_unique<ak::helm::VsockBinding>(std::move(*link));
    }
};

auto helm_link(ak::helm::Binding& b) -> ak::helm::OarLink {
    return ak::helm::OarLink{b,
                             {.address = role_address.reversed(),
                              .mtu = ak::helm::mctp::baseline_mtu,
                              .timeout = std::chrono::seconds{10}}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_drive_without_a_store_is_refused) {
    BOOST_TEST_REQUIRE(app().ok());
    const Dirs d;
    auto s = sb::StorageVmService::start(d.service_config({"Blank"}, {}), app_thread());
    BOOST_TEST_REQUIRE(!s.has_value());
    BOOST_TEST(s.error().find("Blank") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(helm_drives_the_role_over_the_sideband) {
    BOOST_TEST_REQUIRE(app().ok());
    const Dirs d;
    {
        auto s = sb::StorageVmService::start(d.service_config({}, {"DriveA"}), app_thread());
        BOOST_TEST_REQUIRE(s.has_value(), (s ? "" : s.error()));
        Serving serving{std::move(*s), d.root / "sideband.sock"};
        auto binding = serving.helm();
        auto link = helm_link(*binding);
        auto inv = link.function_inventory();
        BOOST_TEST_REQUIRE(inv.has_value());
        BOOST_TEST(inv->functions.size() == functions);
        std::vector<std::byte> wrapped(95, std::byte{0x5A});
        BOOST_TEST(link.create_volume({.volume_id = volume,
                                       .owner_vm = owner,
                                       .capacity_sectors = 16U * 1024U * 2U,
                                       .block_size = 4096,
                                       .wrapped_key = wrapped})
                       .has_value());
        BOOST_TEST(
            link.prepare_function(
                    {.fn = 1,
                     .type = ak::helm::FunctionType::blk_fn,
                     .vm_id = owner,
                     .config = oar::BlkConfig{.volume_id = volume,
                                              .interface = ak::proto::GuestBlockInterface::nvme}})
                .has_value());
        // The controller comes up with the key (Requirement 7.3).
        BOOST_TEST(!fs::exists(d.root / "sock" / "fn-1" / "cntrl"));
        BOOST_TEST(
            link.clean_function({.fn = 1, .action = ak::helm::CleaningAction::drop_volume_key})
                .has_value());
        BOOST_TEST(!fs::exists(d.root / "sock" / "fn-1" / "cntrl"));
        BOOST_TEST(serving.service->connections() == 1U);
        // helm goes and comes back: a new connection is served.
        binding.reset();
        auto again = serving.helm();
        auto link2 = helm_link(*again);
        BOOST_TEST(link2.function_inventory().has_value());
        BOOST_TEST(serving.service->connections() == 2U);
    }
    // The store and its volume outlive the service: load, not format.
    {
        auto s = sb::StorageVmService::start(d.service_config({"DriveA"}, {}), app_thread());
        BOOST_TEST_REQUIRE(s.has_value(), (s ? "" : s.error()));
        BOOST_TEST(((*s)->role().volumes() == std::vector<std::uint64_t>{volume}));
        BOOST_TEST((*s)->unassigned_drives().empty());
    }
    // Drives the storage VM found itself (--boot): the store is loaded and
    // the blank drive is left alone, neither formatted nor an error.
    auto found = d.service_config({}, {});
    found.found_drives = {"Blank", "DriveA"};
    auto s = sb::StorageVmService::start(std::move(found), app_thread());
    BOOST_TEST_REQUIRE(s.has_value(), (s ? "" : s.error()));
    BOOST_TEST(((*s)->role().volumes() == std::vector<std::uint64_t>{volume}));
    BOOST_TEST_REQUIRE((*s)->unassigned_drives().size() == 1U);
    // A malloc bdev takes no NVMe admin commands, so it cannot say it is
    // erased: held (task 6d).
    BOOST_TEST((*s)->unassigned_drives().front() == "Blank (no volume store; no admin queue)");
    BOOST_TEST((*s)->formatted_drives().empty());
}

// Task 6d: what a drive's Sanitize Status log says decides whether a
// found drive with no store is formatted.
BOOST_AUTO_TEST_CASE(only_a_drive_that_says_it_is_erased_is_formatted) {
    using Status = std::expected<ak::oar::blk::SanitizeStatus, sb::DriveAdminFailure>;
    const ak::oar::blk::SanitizeStatus erased{.progress = 0xFFFF,
                                              .state = ak::oar::blk::SanitizeState::never,
                                              .global_data_erased = true,
                                              .command_dw10 = 0};
    auto v = sb::erased_verdict(Status{erased});
    BOOST_TEST(v.erased);
    BOOST_TEST(v.why == "erased");
    auto after = erased;
    after.state = ak::oar::blk::SanitizeState::succeeded;  // metal's wipe
    BOOST_TEST(sb::erased_verdict(Status{after}).erased);

    auto written = erased;
    written.global_data_erased = false;
    v = sb::erased_verdict(Status{written});
    BOOST_TEST(!v.erased);
    BOOST_TEST(v.why == "holds data");
    auto running = erased;
    running.state = ak::oar::blk::SanitizeState::in_progress;
    BOOST_TEST(!sb::erased_verdict(Status{running}).erased);
    v = sb::erased_verdict(Status{
        std::unexpect, sb::DriveAdminFailure{.kind = sb::DriveAdminFailure::Kind::command_failed}});
    BOOST_TEST(!v.erased);
    BOOST_TEST(v.why == "no sanitize status log");
    v = sb::erased_verdict(
        Status{std::unexpect, sb::DriveAdminFailure{.kind = sb::DriveAdminFailure::Kind::removed}});
    BOOST_TEST(!v.erased);
    BOOST_TEST(v.why == "sanitize status unreadable");
}

// ak.format_blank (harbor's latency comparison): a found drive with no
// store gets one, a drive with one is loaded as it was, and a restart
// keeps what the first start made.
BOOST_AUTO_TEST_CASE(format_blank_gives_a_blank_drive_a_store) {
    BOOST_TEST_REQUIRE(app().ok());
    const Dirs d;
    std::vector<std::byte> wrapped(95, std::byte{0x5A});
    {
        auto c = d.service_config({}, {});
        c.found_drives = {"Fresh"};
        c.format_blank = true;
        auto s = sb::StorageVmService::start(std::move(c), app_thread());
        BOOST_TEST_REQUIRE(s.has_value(), (s ? "" : s.error()));
        BOOST_TEST((*s)->unassigned_drives().empty());
        BOOST_TEST(
            ((*s)->formatted_drives() == std::vector<std::string>{"Fresh (ak.format_blank)"}));
        BOOST_TEST((*s)->store_count() == 1U);
        BOOST_TEST(((*s)->role().create_volume({.volume_id = volume + 1,
                                                .owner_vm = owner,
                                                .capacity_sectors = 1024U * 2U,
                                                .block_size = 4096,
                                                .wrapped_key = wrapped}) == oar::Status::ok));
    }
    auto c = d.service_config({}, {});
    c.found_drives = {"Fresh"};
    c.format_blank = true;
    auto s = sb::StorageVmService::start(std::move(c), app_thread());
    BOOST_TEST_REQUIRE(s.has_value(), (s ? "" : s.error()));
    BOOST_TEST((*s)->formatted_drives().empty());
    BOOST_TEST(((*s)->role().volumes() == std::vector<std::uint64_t>{volume + 1}));
}
