// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// DriveAdmin (oar/blk/spdk/drive_admin.hpp) against a real NVMe
// controller with no hardware: the test's SPDK app exports a malloc bdev
// over an NVMe/TCP loopback target and attaches SPDK's NVMe driver to
// it, so Nvme0n1 is an NVMe bdev whose admin commands reach a controller
// (SPDK's NVMe-oF target) and come back. That controller reports no
// Sanitize support, so the sanitize case checks the refusal; the sanitize
// state machine's decoding is drive_health_test's.

#define BOOST_TEST_MODULE drive_admin_test
#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <memory>
#include <string>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

extern "C" {
#include <spdk/nvme_spec.h>
}

#include "oar/blk/spdk/drive_admin.hpp"
#include "spdk_test_app.hpp"

namespace blk = ak::oar::blk;
namespace bs = ak::oar::blk::spdk;
using Kind = bs::DriveAdminFailure::Kind;

namespace {

constexpr std::uint64_t malloc_blocks = 16384;
constexpr std::uint32_t malloc_block_size = 4096;

// A TCP port nothing listens on, for the loopback target.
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

auto config(int port) -> std::string {
    const std::string p = std::to_string(port);
    const std::string blocks = std::to_string(malloc_blocks);
    const std::string bsize = std::to_string(malloc_block_size);
    // Subsystems load in this order once the app is running: the drives,
    // then the target over one of them, then the NVMe driver attached to
    // the target.
    return R"({"subsystems": [
  {"subsystem": "bdev", "config": [
    {"method": "bdev_malloc_create",
     "params": {"name": "Plain", "num_blocks": )" +
           blocks + R"(, "block_size": )" + bsize + R"(}},
    {"method": "bdev_malloc_create",
     "params": {"name": "Backing", "num_blocks": )" +
           blocks + R"(, "block_size": )" + bsize + R"(}}
  ]},
  {"subsystem": "nvmf", "config": [
    {"method": "nvmf_create_transport",
     "params": {"trtype": "TCP", "max_queue_depth": 32, "num_shared_buffers": 64}},
    {"method": "nvmf_create_subsystem",
     "params": {"nqn": "nqn.2026-12.org.bit63:drive-admin-test", "allow_any_host": true,
                "serial_number": "AKTEST0001", "model_number": "AK Loopback Drive"}},
    {"method": "nvmf_subsystem_add_ns",
     "params": {"nqn": "nqn.2026-12.org.bit63:drive-admin-test",
                "namespace": {"bdev_name": "Backing",
                              "uuid": "6b3d1a52-5f0e-4c43-9d6e-0a4b2c7e1f30",
                              "nguid": "6B3D1A525F0E4C439D6E0A4B2C7E1F30"}}},
    {"method": "nvmf_subsystem_add_listener",
     "params": {"nqn": "nqn.2026-12.org.bit63:drive-admin-test",
                "listen_address": {"trtype": "TCP", "adrfam": "IPv4",
                                   "traddr": "127.0.0.1", "trsvcid": ")" +
           p + R"("}}}
  ]},
  {"subsystem": "bdev", "config": [
    {"method": "bdev_nvme_attach_controller",
     "params": {"name": "Nvme0", "trtype": "TCP", "adrfam": "IPv4", "traddr": "127.0.0.1",
                "trsvcid": ")" +
           p + R"(", "subnqn": "nqn.2026-12.org.bit63:drive-admin-test"}}
  ]}
]})";
}

auto app() -> ak::test::SpdkApp& {
    static ak::test::SpdkApp instance{config(free_port())};
    return instance;
}

// Opens the loopback drive on the app thread. No Boost checks there: a
// failed REQUIRE throws, and SPDK's thread cannot take an exception.
auto open_drive() -> std::unique_ptr<bs::DriveAdmin> {
    std::unique_ptr<bs::DriveAdmin> drive;
    app().run([&drive] {
        if (auto d = bs::DriveAdmin::open("Nvme0n1")) {
            drive = std::move(*d);
        }
    });
    return drive;
}

}  // namespace

BOOST_AUTO_TEST_CASE(app_starts) {
    BOOST_TEST_REQUIRE(app().ok());
}

BOOST_AUTO_TEST_CASE(only_nvme_bdevs_open) {
    BOOST_TEST_REQUIRE(app().ok());
    bool missing_refused = false;
    bool plain_refused = false;
    app().run([&missing_refused, &plain_refused] {
        auto missing = bs::DriveAdmin::open("NoSuchDrive");
        missing_refused = !missing && missing.error().kind == Kind::not_found;
        auto plain = bs::DriveAdmin::open("Plain");
        plain_refused = !plain && plain.error().kind == Kind::not_nvme;
    });
    BOOST_TEST(missing_refused);
    BOOST_TEST(plain_refused);
}

BOOST_AUTO_TEST_CASE(identify_and_health_reach_the_controller) {
    BOOST_TEST_REQUIRE(app().ok());
    auto drive = open_drive();
    BOOST_TEST_REQUIRE(drive != nullptr);
    BOOST_TEST(drive->size_bytes() == malloc_blocks * malloc_block_size);

    auto id = app().await<bs::DriveAdmin::Result<blk::ControllerIdentity>>(
        [&drive](auto done) { drive->identify(std::move(done)); });
    BOOST_TEST_REQUIRE(id.has_value());
    BOOST_TEST(id->serial == "AKTEST0001");
    BOOST_TEST(id->model == "AK Loopback Drive");
    BOOST_TEST(!id->firmware.empty());
    BOOST_TEST((id->sanitize == blk::SanitizeCaps{}));

    // SPDK's target answers the SMART page without filling it in: all
    // zeros, so no critical warning.
    auto smart = app().await<bs::DriveAdmin::Result<blk::SmartLog>>(
        [&drive](auto done) { drive->health(std::move(done)); });
    BOOST_TEST_REQUIRE(smart.has_value());
    BOOST_TEST(smart->critical_warning == 0);

    // One call at a time: a second one while the first is at the drive
    // is refused at once, and the first still completes.
    struct Busy {
        bool second_refused{false};
        bool first_ok{false};
    };
    auto busy = app().await<Busy>([&drive](auto done) {
        auto refused = std::make_shared<bool>(false);
        drive->health([refused, done = std::move(done)](auto r) mutable {
            done(Busy{.second_refused = *refused, .first_ok = r.has_value()});
        });
        drive->identify(
            [refused](auto r) { *refused = !r.has_value() && r.error().kind == Kind::busy; });
    });
    BOOST_TEST(busy.second_refused);
    BOOST_TEST(busy.first_ok);

    app().run([&drive] { drive.reset(); });
}

BOOST_AUTO_TEST_CASE(a_drive_without_sanitize_is_refused) {
    BOOST_TEST_REQUIRE(app().ok());
    auto drive = open_drive();
    BOOST_TEST_REQUIRE(drive != nullptr);
    int progress_calls = 0;
    auto r = app().await<bs::DriveAdmin::Result<void>>([&drive, &progress_calls](auto done) {
        drive->sanitize([&progress_calls](const bs::SanitizeProgress&) { ++progress_calls; },
                        std::move(done), std::chrono::milliseconds{10});
    });
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().kind == Kind::unsupported));
    BOOST_TEST(progress_calls == 0);

    // The Sanitize Status page itself is one the target does not keep:
    // the drive fails the command (Invalid Log Page) and the
    // caller sees the drive's status.
    auto status = app().await<bs::DriveAdmin::Result<blk::SanitizeStatus>>(
        [&drive](auto done) { drive->sanitize_status(std::move(done)); });
    BOOST_TEST_REQUIRE(!status.has_value());
    BOOST_TEST((status.error().kind == Kind::command_failed));
    BOOST_TEST(status.error().sct == SPDK_NVME_SCT_COMMAND_SPECIFIC);
    BOOST_TEST(status.error().sc == SPDK_NVME_SC_INVALID_LOG_PAGE);

    app().run([&drive] { drive.reset(); });
}
