// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-storage-vm: the storage VM's oar-blk (.kiro/specs/storage-vm-nvme/
// task 9). SPDK's NVMe-oF target with one controller per attached volume,
// on the storage VM's drives, driven by helm over the sideband.
//
//   ak-storage-vm --functions N --spdk-config FILE --addr A --helm-addr A
//                 --eid E --helm-eid E [--drive BDEV ...] [--format-drive BDEV ...]
//                 [--queues N] [--cpus MASK] [--pci-root DIR]
//                 [--sideband-unix PATH] [--no-notify]
//
// --spdk-config is SPDK's JSON configuration: it attaches the drives
// (bdev_nvme_attach_controller over the passed-through NVMe functions)
// and nothing else this program makes. Each --drive is a bdev holding a
// volume store; each --format-drive gets a new one, which erases it: hull
// passes that only for a drive the controller has just assigned. --queues
// is the per-controller queue cap (default 8), --cpus SPDK's reactor mask
// (default 0x1), --pci-root where the doorbell pages and windows appear
// (default /sys/bus/pci/devices).
//
// helm reaches the sideband through hull on vsock port 2050 (or, for
// tests, a Unix stream socket at --sideband-unix); packets are VsockLink
// frames. Interrupts go to the host's notify port (CID 2, port 2049) on one
// connection that every controller shares; it is dialled before any
// controller exists and dialled again, at the same descriptor number,
// whenever it drops, so the controllers' notify fd stays valid.
// --no-notify leaves interrupts as eventfds (tests only).
//
// SIGINT or SIGTERM: every function is cleaned (controllers stopped, keys
// wiped), the stores are unloaded, then SPDK stops.

#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "oar/blk/spdk/storage_vm_service.hpp"
#include "proto/storage_vm_layout.hpp"

extern "C" {
#include <spdk/bdev.h>
#include <spdk/event.h>
#include <spdk/thread.h>
}

namespace {

namespace sb = ak::oar::blk::spdk;
namespace proto = ak::proto;

constexpr std::string_view log_name = "ak-storage-vm";
constexpr int exit_usage = 2;
constexpr int base_auto = 0;
constexpr std::uint64_t max_bus_addr = 0x7F;
constexpr std::uint64_t max_eid = 0xFE;

struct Options {
    std::uint16_t functions{0};
    std::uint16_t queues{sb::default_queue_cap};
    std::string spdk_config;
    std::string cpus{"0x1"};
    std::string pci_root{"/sys/bus/pci/devices"};
    std::string sideband_unix;
    bool notify{true};
    std::vector<std::string> drives;
    std::vector<std::string> format_drives;
    std::optional<std::uint64_t> addr, helm_addr, eid, helm_eid;
};

auto usage() -> int {
    std::println(stderr,
                 "usage: {} --functions N --spdk-config FILE --addr A --helm-addr A --eid E "
                 "--helm-eid E\n"
                 "       [--drive BDEV ...] [--format-drive BDEV ...] [--queues N] [--cpus MASK]\n"
                 "       [--pci-root DIR] [--sideband-unix PATH] [--no-notify]",
                 log_name);
    return exit_usage;
}

auto parse_u64(std::string_view s, std::uint64_t max) -> std::optional<std::uint64_t> {
    const std::string text{s};
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(text.c_str(), &end, base_auto);
    if (errno != 0 || end == text.c_str() || *end != '\0' || v > max) {
        return std::nullopt;
    }
    return v;
}

auto parse(int argc, char** argv) -> std::optional<Options> {
    Options o;
    const std::vector<std::string_view> args(argv + 1, argv + argc);
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto arg = args[i];
        if (arg == "--no-notify") {
            o.notify = false;
            continue;
        }
        if (i + 1 >= args.size()) {
            return std::nullopt;
        }
        const auto value = args[++i];
        if (arg == "--functions") {
            const auto n = parse_u64(value, sb::max_storage_functions);
            if (!n || *n == 0) {
                return std::nullopt;
            }
            o.functions = static_cast<std::uint16_t>(*n);
        } else if (arg == "--queues") {
            const auto n = parse_u64(value, sb::max_queue_cap);
            if (!n || *n == 0) {
                return std::nullopt;
            }
            o.queues = static_cast<std::uint16_t>(*n);
        } else if (arg == "--spdk-config") {
            o.spdk_config = value;
        } else if (arg == "--cpus") {
            o.cpus = value;
        } else if (arg == "--pci-root") {
            o.pci_root = value;
        } else if (arg == "--sideband-unix") {
            o.sideband_unix = value;
        } else if (arg == "--drive") {
            o.drives.emplace_back(value);
        } else if (arg == "--format-drive") {
            o.format_drives.emplace_back(value);
        } else if (arg == "--addr") {
            o.addr = parse_u64(value, max_bus_addr);
        } else if (arg == "--helm-addr") {
            o.helm_addr = parse_u64(value, max_bus_addr);
        } else if (arg == "--eid") {
            o.eid = parse_u64(value, max_eid);
        } else if (arg == "--helm-eid") {
            o.helm_eid = parse_u64(value, max_eid);
        } else {
            return std::nullopt;
        }
    }
    if (o.functions == 0 || o.spdk_config.empty() || !o.addr || !o.helm_addr || !o.eid ||
        !o.helm_eid) {
        return std::nullopt;
    }
    return o;
}

// A connected stream to the host's notify port, or -1.
auto dial_notify() -> int {
    const int fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_vm addr{};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = proto::storage_vm_host_cid;
    addr.svm_port = proto::storage_vm_notify_port;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

auto hung_up(int fd) -> bool {
    pollfd p{.fd = fd, .events = POLLRDHUP, .revents = 0};
    return ::poll(&p, 1, 0) > 0 && (p.revents & (POLLRDHUP | POLLHUP | POLLERR)) != 0;
}

// The sideband's listening socket.
auto listen_sideband(const std::string& unix_path) -> int {
    int fd = -1;
    if (unix_path.empty()) {
        fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_vm addr{};
        addr.svm_family = AF_VSOCK;
        addr.svm_cid = VMADDR_CID_ANY;
        addr.svm_port = proto::storage_vm_sideband_port;
        if (fd >= 0 && ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            fd = -1;
        }
    } else {
        fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (unix_path.size() >= sizeof(addr.sun_path)) {
            ::close(fd);
            return -1;
        }
        std::memcpy(addr.sun_path, unix_path.c_str(), unix_path.size());
        struct stat st{};
        if (::lstat(unix_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
            std::filesystem::remove(unix_path);
        }
        if (fd >= 0 && ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            fd = -1;
        }
    }
    if (fd >= 0 && ::listen(fd, 1) != 0) {
        ::close(fd);
        fd = -1;
    }
    return fd;
}

struct Context {
    Options opts;
    std::atomic<bool> stop{false};
    std::thread control;
    int exit_code{EXIT_SUCCESS};
};

Context* g_ctx = nullptr;

// The control thread: everything but SPDK's own reactor.
auto control(Context& ctx, spdk_thread* app) -> void {
    const Options& o = ctx.opts;
    int notify = -1;
    if (o.notify) {
        // hull listens once it has the storage VM up; until then, retry.
        while (!ctx.stop.load() && (notify = dial_notify()) < 0) {
            std::this_thread::sleep_for(std::chrono::seconds{1});
        }
    }
    if (!ctx.stop.load()) {
        auto service = sb::StorageVmService::start(
            {.functions = o.functions,
             .queue_cap = o.queues,
             .drives = o.drives,
             .format_drives = o.format_drives,
             .endpoints =
                 {.pci_root = o.pci_root, .notify_fd = notify, .vsock = true, .socket_dir = {}},
             .link = {.address = {.local_addr = static_cast<std::uint8_t>(*o.addr),
                                  .peer_addr = static_cast<std::uint8_t>(*o.helm_addr),
                                  .local_eid = static_cast<std::uint8_t>(*o.eid),
                                  .peer_eid = static_cast<std::uint8_t>(*o.helm_eid)},
                      .mtu = ak::helm::mctp::baseline_mtu,
                      .timeout = {}}},
            app);
        const int listener = service ? listen_sideband(o.sideband_unix) : -1;
        if (!service) {
            std::println(stderr, "{}: {}", log_name, service.error());
            ctx.exit_code = EXIT_FAILURE;
        } else if (listener < 0) {
            std::println(stderr, "{}: sideband listen: {}", log_name, std::strerror(errno));
            ctx.exit_code = EXIT_FAILURE;
        } else {
            std::println(stderr, "{}: {} function(s), {} drive(s), serving", log_name, o.functions,
                         o.drives.size() + o.format_drives.size());
            (*service)->serve(listener, ctx.stop, [&notify] {
                if (notify < 0 || !hung_up(notify)) {
                    return;
                }
                // Keep the descriptor number the controllers were given.
                if (const int fresh = dial_notify(); fresh >= 0) {
                    static_cast<void>(::dup3(fresh, notify, O_CLOEXEC));
                    ::close(fresh);
                }
            });
            ::close(listener);
        }
        service = std::unexpected(std::string{});  // cleans functions, unloads stores
    }
    if (notify >= 0) {
        ::close(notify);
    }
    static_cast<void>(spdk_thread_send_msg(app, [](void* /*arg*/) { spdk_app_stop(0); }, nullptr));
}

auto started(void* arg) -> void {
    auto* ctx = static_cast<Context*>(arg);
    spdk_thread* app = spdk_get_thread();
    ctx->control = std::thread{[ctx, app] { control(*ctx, app); }};
}

auto shutdown() -> void {
    if (g_ctx != nullptr) {
        g_ctx->stop.store(true);
    }
}

}  // namespace

auto main(int argc, char** argv) -> int {
    auto opts = parse(argc, argv);
    if (!opts) {
        return usage();
    }
    // A notify write to a host that hung up must not kill the process.
    static_cast<void>(std::signal(SIGPIPE, SIG_IGN));
    Context ctx;
    ctx.opts = std::move(*opts);
    g_ctx = &ctx;

    spdk_app_opts sopts{};
    spdk_app_opts_init(&sopts, sizeof(sopts));
    sopts.name = log_name.data();
    sopts.json_config_file = ctx.opts.spdk_config.c_str();
    sopts.reactor_mask = ctx.opts.cpus.c_str();
    sopts.rpc_addr = nullptr;
    sopts.shutdown_cb = shutdown;
    // No bdev module reads a tenant's volume looking for partition tables
    // or RAID labels.
    spdk_bdev_opts bopts{};
    spdk_bdev_get_opts(&bopts, sizeof(bopts));
    bopts.bdev_auto_examine = false;
    static_cast<void>(spdk_bdev_set_opts(&bopts));
    const int rc = spdk_app_start(&sopts, started, &ctx);
    if (ctx.control.joinable()) {
        ctx.control.join();
    }
    spdk_app_fini();
    g_ctx = nullptr;
    if (rc != 0) {
        std::println(stderr, "{}: SPDK app: {}", log_name, rc);
        return EXIT_FAILURE;
    }
    return ctx.exit_code;
}
