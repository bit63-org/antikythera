// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// A test-only iSCSI target for the guest firmware's iSCSI boot check
// (.kiro/specs/storage-vm-nvme/ task 17d, hull/guest-firmware/check.sh):
// the storage VM's own IscsiPortal and IscsiTarget (SPDK patch 0006)
// serving a disk image file as LUN 0 through an AIO bdev, with the names
// and mutual CHAP a VM's attachment gets. It first writes the fw_cfg file
// hull would write for that VM (proto::encode_guest_iscsi_boot, naming
// the listening address), then runs until SIGINT or SIGTERM.
//
//   ak-iscsi-boot-target IMAGE IPV4 VM_ID VOLUME_ID SECRET PEER_SECRET
//                        FW_CFG_FILE [LISTEN]
//
// It listens on IPV4 unless LISTEN names another address (QEMU's user
// network: the guest reaches the host's loopback as 10.0.2.2).
// IDs in hex; secrets 16 characters of [A-Za-z0-9], as helm draws them.

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>

#include <unistd.h>

#include <arpa/inet.h>

#include "oar/blk/spdk/iscsi_target.hpp"
#include "proto/iscsi_boot.hpp"
#include "proto/storage_target.hpp"

extern "C" {
#include <spdk/bdev.h>
#include <spdk/event.h>
#include <spdk/log.h>
}

namespace {

namespace sb = ak::oar::blk::spdk;

struct Args {
    std::string image;
    std::string host;
    std::uint16_t port{ak::proto::storage_target_iscsi_port};
    std::string volume_id;
    sb::IscsiInitiatorAccess access;
};

struct State {
    Args args;
    std::unique_ptr<sb::IscsiPortal> portal;
    std::unique_ptr<sb::IscsiTarget> target;
    std::string config;
};

auto fail(const char* what, const sb::IscsiFailure& f) -> void {
    std::fprintf(stderr, "ak-iscsi-boot-target: %s: %s (rc %d)\n", what, sb::to_string(f.kind),
                 f.rc);
    spdk_app_stop(1);
}

auto started(void* arg) -> void {
    auto* s = static_cast<State*>(arg);
    auto portal = sb::IscsiPortal::create({.tag = 1, .host = s->args.host, .port = s->args.port});
    if (!portal) {
        fail("portal", portal.error());
        return;
    }
    s->portal = std::move(*portal);
    auto target = sb::IscsiTarget::create({.volume_id = s->args.volume_id,
                                           .bdev_name = "boot",
                                           .portal_tag = 1,
                                           .tag = 1,
                                           .initiator = s->args.access});
    if (!target) {
        fail("target", target.error());
        return;
    }
    s->target = std::move(*target);
    std::printf("ak-iscsi-boot-target: serving %s as %s on %s:%u\n", s->args.image.c_str(),
                s->target->iqn().c_str(), s->args.host.c_str(), unsigned{s->args.port});
    std::fflush(stdout);
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc != 8 && argc != 9) {
        std::fprintf(stderr,
                     "usage: %s IMAGE IPV4 VM_ID VOLUME_ID SECRET PEER_SECRET FW_CFG_FILE "
                     "[LISTEN]\n",
                     argv[0]);
        return 2;
    }
    State s;
    s.args.image = argv[1];
    s.args.host = argc == 9 ? argv[8] : argv[2];
    const std::uint64_t vm_id = std::strtoull(argv[3], nullptr, 16);
    const std::uint64_t volume_id = std::strtoull(argv[4], nullptr, 16);
    const std::string_view secret{argv[5]};
    const std::string_view peer_secret{argv[6]};
    in_addr addr{};
    if (::inet_pton(AF_INET, argv[2], &addr) != 1 || vm_id == 0 || volume_id == 0) {
        std::fprintf(stderr, "ak-iscsi-boot-target: bad address or ID\n");
        return 2;
    }
    std::array<std::uint8_t, 4> ipv4{};
    std::memcpy(ipv4.data(), &addr, ipv4.size());
    const auto blob =
        ak::proto::encode_guest_iscsi_boot(vm_id, volume_id, secret, peer_secret, ipv4);
    if (!blob) {
        std::fprintf(stderr, "ak-iscsi-boot-target: the settings do not encode\n");
        return 2;
    }
    {
        std::FILE* f = std::fopen(argv[7], "wb");
        if (f == nullptr || std::fwrite(blob->data(), 1, blob->size(), f) != blob->size() ||
            std::fclose(f) != 0) {
            std::perror("fw_cfg file");
            return 1;
        }
    }
    s.args.volume_id = ak::proto::storage_volume_id_text(volume_id);
    const auto initiator = ak::proto::storage_initiator_name(vm_id);
    s.args.access = {.initiator_name = initiator,
                     .chap_user = initiator,
                     .chap_secret = std::string{secret},
                     .mutual_user = std::string{ak::proto::storage_target_chap_name},
                     .mutual_secret = std::string{peer_secret}};
    // The image as an AIO bdev named "boot", 512-byte blocks as firmware
    // expects of a boot disk. EDK2's initiator answers the target's NOP-In
    // only while it has a command out, and a TCG guest is slow: the
    // longest NOP interval and timeout SPDK allows.
    s.config = std::string{"/tmp/ak-iscsi-boot-target-"} + std::to_string(::getpid()) + ".json";
    {
        std::FILE* f = std::fopen(s.config.c_str(), "w");
        if (f == nullptr) {
            std::perror("config");
            return 1;
        }
        std::fprintf(f,
                     R"({"subsystems":[{"subsystem":"bdev","config":[{"method":"bdev_aio_create",)"
                     R"("params":{"name":"boot","filename":"%s","block_size":512}}]},)"
                     R"({"subsystem":"iscsi","config":[{"method":"iscsi_set_options",)"
                     R"("params":{"nop_in_interval":60,"nop_timeout":60}}]}]})",
                     s.args.image.c_str());
        std::fclose(f);
    }
    spdk_app_opts opts{};
    spdk_app_opts_init(&opts, sizeof(opts));
    opts.name = "ak_iscsi_boot_target";
    opts.no_huge = true;
    opts.mem_size = 1024;
    opts.no_pci = true;
    opts.rpc_addr = nullptr;
    opts.reactor_mask = "0x1";
    opts.disable_cpumask_locks = true;  // beside other SPDK apps on the machine
    opts.print_level = SPDK_LOG_NOTICE;
    opts.json_config_file = s.config.c_str();
    spdk_bdev_opts bopts{};
    spdk_bdev_get_opts(&bopts, sizeof(bopts));
    bopts.bdev_io_pool_size = 1024;
    bopts.bdev_io_cache_size = 64;
    bopts.bdev_auto_examine = false;
    static_cast<void>(spdk_bdev_set_opts(&bopts));
    const int rc = spdk_app_start(&opts, started, &s);
    // The app has stopped: the target and portal go with the process
    // (their destructors call into SPDK threads that no longer run).
    static_cast<void>(s.target.release());
    static_cast<void>(s.portal.release());
    spdk_app_fini();
    std::remove(s.config.c_str());
    return rc == 0 ? 0 : 1;
}
