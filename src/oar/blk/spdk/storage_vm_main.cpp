// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-storage-vm: the storage VM's oar-blk (.kiro/specs/storage-vm-nvme/
// task 9). SPDK's NVMe-oF target with one controller per attached volume,
// on the storage VM's drives, driven by helm over the sideband.
//
//   ak-storage-vm --functions N --spdk-config FILE --addr A --helm-addr A
//                 --eid E --helm-eid E [--drive BDEV ...] [--format-drive BDEV ...]
//                 [--queues N] [--cpus MASK] [--pci-root DIR]
//                 [--sideband-unix PATH] [--sideband-ether N] [--no-notify]
//                 [--server-id N --controller-key ID:HEX [--controller-key ID:HEX ...]
//                  --storage-ca FILE --storage-key FILE --storage-cert FILE]
//                 [--image-cache DIR [--image-cache-bytes N] --image-store ID=PATH ...]
//                 [--targets N --target-address IPV4 [--target-address6 IPV6]]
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
// frames. With --sideband-ether N (ak.sideband=ether under --boot: a
// BlueField-2 host, storage-vm-nvme Requirement 19.3) each frame is one of
// helm's Ethernet sideband frames instead, which hull copies to and from
// the host port, and this program runs the session's data end as slot N.
// Interrupts go to the host's notify port (CID 2, port 2049) on one
// connection that every controller shares; it is dialled before any
// controller exists and dialled again, at the same descriptor number,
// whenever it drops, so the controllers' notify fd stays valid.
// --no-notify leaves interrupts as eventfds and sends hull no heartbeat
// (tests only). Otherwise a thread beats on the heartbeat port (CID 2,
// port 2051) every 5 s once the reactor has answered, and hull fences a
// storage VM that misses three (task 11).
//
// Network volumes (task 10), as ak-oar-blk takes them, all or none:
// --server-id is this server, the one the controller's ReplicaConfigs and
// VolumeLayouts must name; each --controller-key a controller key ID and
// its Ed25519 public key (64 hex digits) that signs them; --storage-ca
// the storage CA every hold and khold certificate chains to; --storage-key
// the role's ECDSA key (made on first start, 0600) and --storage-cert
// where the certificate helm enrolls goes. Without them the role refuses
// network attachments.
//
// Image volumes (task 10), as ak-oar-blk takes them: each --image-store
// names an object store by the ID volumes carry and the file configuring
// it (image_store_config.hpp); --image-cache is the directory of the chunk
// cache they share, --image-cache-bytes its budget (default 1 GiB). Each
// attachment's overlay is the volume's own data area on the drive. helm
// may also send stores over the sideband (image_stores, task 6d), which
// need --image-cache; an ID it sends overrides the --image-store of that
// ID. Boot mode has only helm's: the image carries no store settings or
// keys.
//
// Target functions (task 17): --targets N with --target-address serves
// NVMe/TCP and iSCSI attachments on that address (storage_role.hpp), and
// on --target-address6 too when it is given.
//
//   ak-storage-vm --boot [--cmdline FILE] [--pci-root DIR]
//
// is how the storage VM image runs it (hull/storage-vm-init.conf; task 6):
// everything above comes from the image and from hull's part of the
// kernel command line (--cmdline, default /proc/cmdline; proto/
// storage_vm_boot.hpp): the number of functions and the queue cap from
// it, the sideband addresses from its slot, the reactor on vCPU 1 (vCPU 0
// is the kernel's and this program's control thread, vCPU 2 the backend
// worker's; design "CPU and memory"). Before SPDK starts it mounts
// hugetlbfs on /dev/hugepages, hands every NVMe drive hull gave it to
// vfio-pci (oar/blk/storage_vm_drives.hpp) and writes SPDK's
// configuration attaching them to /run/ak-storage-vm/spdk.json, and
// points OpenSSL at the image's configuration. A drive
// with a volume store is loaded; one without gets a new store only when
// its Sanitize Status log says no data was written to it since it was
// made or last sanitized (task 6d), or when the line has ak.format_blank
// (harbor and the bench); any other is held and never formatted. The
// storage network function (the VM's one Ethernet
// interface) comes up with ak.ip's addresses and ak.gw's routes; with
// ak.server_id, and controller keys and a storage CA compiled into the
// image (storage_vm_trust.hpp), the role takes network volumes, its
// storage key made fresh under /run each boot and enrolled through helm.
// With ak.target=1 the interface also holds the storage target address
// (169.254.169.252, and fd00:ec2::252 where the kernel has IPv6) with the
// guest alias prefixes routed on-link (storage_vm_net.hpp), and the role
// offers storage_vm_targets target functions on both addresses; without
// it, or without a storage network, it offers none. Image volumes use a
// 256 MiB chunk cache under /run/ak-storage-vm and the stores helm sends.
//
// SIGINT or SIGTERM: every function is cleaned (controllers stopped, keys
// wiped), the stores are unloaded, then SPDK stops.

#include <fcntl.h>
#include <poll.h>
#include <sys/mount.h>
#include <sys/socket.h>
// After <sys/socket.h>: it uses struct sockaddr and sa_family_t without
// including them (arm64's libc headers don't bring them in beforehand).
#include <linux/vm_sockets.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <future>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "hull/cell_keys.hpp"
#include "hull/host_setup.hpp"
#include "objstore/chunk_cache.hpp"
#include "oar/blk/image_volumes.hpp"
#include "oar/blk/spdk/storage_vm_service.hpp"
#include "oar/blk/spdk/storage_vm_trust.hpp"
#include "oar/blk/storage_vm_net.hpp"
#include "oar/blk/storage_vm_drives.hpp"
#include "proto/storage_vm_boot.hpp"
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
    bool boot{false};
    std::string cmdline{"/proc/cmdline"};
    std::uint16_t functions{0};
    std::uint16_t queues{sb::default_queue_cap};
    std::string spdk_config;
    std::string cpus{"0x1"};
    std::string pci_root{"/sys/bus/pci/devices"};
    std::string sideband_unix;
    std::optional<std::uint8_t> ether_sideband;  // ak.sideband=ether, or --sideband-ether N
    bool notify{true};
    std::vector<std::string> drives;
    std::vector<std::string> format_drives;
    std::vector<std::string> found_drives;
    bool format_blank{false};  // --boot's ak.format_blank
    std::optional<std::uint64_t> addr, helm_addr, eid, helm_eid;
    // Network volumes.
    std::optional<std::uint64_t> server_id;
    std::vector<ak::hull::ControllerKey> keys;
    std::string storage_ca, storage_key, storage_cert;
    std::string storage_ca_pem;  // --boot: the image's, in place of --storage-ca
    // Image volumes.
    std::string image_cache;
    std::uint64_t image_cache_bytes{std::uint64_t{1} << 30U};
    std::map<std::uint16_t, std::string> image_stores;
    std::uint16_t targets{0};
    std::string target_address;
    std::string target_address6;
};

constexpr std::string_view boot_reactor_mask = "0x2";  // vCPU 1
constexpr const char* hugepage_dir = "/dev/hugepages";
constexpr std::string_view boot_run_dir = "/run/ak-storage-vm";
// --boot's image chunk cache budget: the cache is in /run, so in the VM's
// memory beside SPDK's pages (the overlay of each attachment is on its
// volume, so this holds only image chunks read ahead).
constexpr std::uint64_t boot_image_cache_bytes = std::uint64_t{256} << 20U;
constexpr std::string_view drivers_probe = "/sys/bus/pci/drivers_probe";
// The image's (hull/storage-vm-openssl.cnf): SPDK's environment will not
// start without a configuration file, and the image has no /usr/lib/ssl.
constexpr const char* boot_openssl_conf = "/etc/ak-storage-vm/openssl.cnf";

auto usage() -> int {
    std::println(stderr,
                 "usage: {} --functions N --spdk-config FILE --addr A --helm-addr A --eid E "
                 "--helm-eid E\n"
                 "       [--drive BDEV ...] [--format-drive BDEV ...] [--queues N] [--cpus MASK]\n"
                 "       [--pci-root DIR] [--sideband-unix PATH] [--sideband-ether N]\n"
                 "       [--no-notify]\n"
                 "       [--server-id N --controller-key ID:HEX [...] --storage-ca FILE\n"
                 "        --storage-key FILE --storage-cert FILE]\n"
                 "       [--image-cache DIR [--image-cache-bytes N] --image-store ID=PATH ...]\n"
                 "       [--targets N --target-address IPV4 [--target-address6 IPV6]]\n"
                 "   or: {} --boot [--cmdline FILE] [--pci-root DIR]",
                 log_name, log_name);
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
        if (arg == "--boot") {
            o.boot = true;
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
        } else if (arg == "--cmdline") {
            o.cmdline = value;
        } else if (arg == "--pci-root") {
            o.pci_root = value;
        } else if (arg == "--sideband-unix") {
            o.sideband_unix = value;
        } else if (arg == "--sideband-ether") {
            const auto n = parse_u64(value, 8);
            if (!n || *n == 0) {
                return std::nullopt;
            }
            o.ether_sideband = static_cast<std::uint8_t>(*n);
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
        } else if (arg == "--server-id") {
            o.server_id = parse_u64(value, UINT64_MAX);
            if (!o.server_id || *o.server_id == 0) {
                return std::nullopt;
            }
        } else if (arg == "--controller-key") {
            // One ID:HEX, in the format hull's compiled-in keys use.
            auto keys = ak::hull::parse_controller_keys(value);
            if (!keys || keys->size() != 1) {
                return std::nullopt;
            }
            o.keys.push_back(keys->front());
        } else if (arg == "--storage-ca") {
            o.storage_ca = value;
        } else if (arg == "--storage-key") {
            o.storage_key = value;
        } else if (arg == "--storage-cert") {
            o.storage_cert = value;
        } else if (arg == "--targets") {
            const auto n = parse_u64(value, sb::max_storage_targets);
            if (!n || *n == 0) {
                return std::nullopt;
            }
            o.targets = static_cast<std::uint16_t>(*n);
        } else if (arg == "--target-address") {
            o.target_address = value;
        } else if (arg == "--target-address6") {
            o.target_address6 = value;
        } else if (arg == "--image-cache") {
            o.image_cache = value;
        } else if (arg == "--image-cache-bytes") {
            const auto n = parse_u64(value, UINT64_MAX);
            if (!n || *n == 0) {
                return std::nullopt;
            }
            o.image_cache_bytes = *n;
        } else if (arg == "--image-store") {
            const auto eq = value.find('=');
            const auto id = eq == std::string_view::npos
                                ? std::nullopt
                                : parse_u64(value.substr(0, eq), UINT16_MAX);
            if (!id || *id == 0 || eq + 1 == value.size() ||
                !o.image_stores.emplace(static_cast<std::uint16_t>(*id), value.substr(eq + 1))
                     .second) {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }
    const bool any_network = o.server_id || !o.keys.empty() || !o.storage_ca.empty() ||
                             !o.storage_key.empty() || !o.storage_cert.empty();
    const bool all_network = o.server_id && !o.keys.empty() && !o.storage_ca.empty() &&
                             !o.storage_key.empty() && !o.storage_cert.empty();
    if (any_network && !all_network) {
        return std::nullopt;
    }
    if (o.image_stores.empty() != o.image_cache.empty()) {
        return std::nullopt;  // both or neither
    }
    if ((o.targets == 0) != o.target_address.empty() ||
        (!o.target_address6.empty() && o.targets == 0)) {
        return std::nullopt;  // both or neither, and IPv6 only beside them
    }
    if (o.boot) {
        if (any_network || !o.image_cache.empty() || o.targets != 0) {
            return std::nullopt;
        }
        // Everything else comes from the image and hull's command line.
        const bool only_boot_options = o.functions == 0 && o.spdk_config.empty() && !o.addr &&
                                       !o.helm_addr && !o.eid && !o.helm_eid && o.drives.empty() &&
                                       o.format_drives.empty() && o.sideband_unix.empty() &&
                                       o.notify;
        return only_boot_options ? std::optional{o} : std::nullopt;
    }
    if (o.functions == 0 || o.spdk_config.empty() || !o.addr || !o.helm_addr || !o.eid ||
        !o.helm_eid) {
        return std::nullopt;
    }
    return o;
}

auto slurp(const std::string& path) -> std::optional<std::string> {
    std::ifstream in{path};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

// --boot: the storage VM's own set-up, before SPDK starts. What failed.
auto boot(Options& o) -> std::expected<void, std::string> {
    const auto line = slurp(o.cmdline);
    if (!line) {
        return std::unexpected(o.cmdline + ": unreadable");
    }
    const auto b = proto::parse_storage_vm_cmdline(*line);
    if (!b) {
        return std::unexpected(o.cmdline + ": " + b.error());
    }
    o.functions = b->functions;
    o.queues = b->queues.value_or(sb::default_queue_cap);
    o.format_blank = b->format_blank;
    if (b->ether_sideband) {
        o.ether_sideband = b->number;  // helm on a BlueField-2's card (Requirement 19.3)
    }
    const auto a = proto::storage_vm_sideband_address(b->slot);
    o.addr = a.addr;
    o.helm_addr = a.helm_addr;
    o.eid = a.eid;
    o.helm_eid = a.helm_eid;
    o.cpus = boot_reactor_mask;
    if (::setenv("OPENSSL_CONF", boot_openssl_conf, 1) != 0) {
        return std::unexpected(std::string{"setenv OPENSSL_CONF"});
    }

    // SPDK's memory: the pages hull's hugepages= reserved.
    std::error_code ec;
    std::filesystem::create_directories(hugepage_dir, ec);
    if (::mount("hugetlbfs", hugepage_dir, "hugetlbfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                "pagesize=2M") != 0 &&
        errno != EBUSY) {
        return std::unexpected(std::format("mount {}: {}", hugepage_dir, std::strerror(errno)));
    }

    // The drives, each to vfio-pci; one that cannot be taken is left out.
    std::vector<std::string> taken;
    for (const auto& bdf : ak::oar::blk::find_nvme_drives(o.pci_root)) {
        if (auto ok = ak::oar::blk::bind_to_vfio(o.pci_root, std::string{drivers_probe}, bdf);
            !ok) {
            std::println(stderr, "{}: drive {}", log_name, ok.error());
            continue;
        }
        std::println(stderr, "{}: drive {} is {}", log_name, bdf,
                     ak::oar::blk::drive_bdev(taken.size()));
        o.found_drives.push_back(ak::oar::blk::drive_bdev(taken.size()));
        taken.push_back(bdf);
    }
    std::filesystem::create_directories(std::string{boot_run_dir}, ec);
    o.spdk_config = std::string{boot_run_dir} + "/spdk.json";
    std::ofstream out{o.spdk_config, std::ios::trunc};
    out << ak::oar::blk::spdk_drive_config(taken);
    out.flush();
    if (!out) {
        return std::unexpected(o.spdk_config + ": cannot write");
    }
    std::println(stderr, "{}: storage VM {}, slot {}, {} function(s), {} drive(s)", log_name,
                 b->number, b->slot, o.functions, taken.size());

    // The storage network function, and what network volumes need.
    if (const auto ifname = ak::oar::blk::storage_interface(); ifname) {
        if (auto up = ak::oar::blk::configure_storage_network(*ifname, b->ips); !up) {
            return std::unexpected("storage network: " + up.error());
        }
        std::string addrs;
        for (const auto& ip : b->ips) {
            addrs += " " + proto::storage_vm_ip_text(ip);
        }
        std::println(stderr, "{}: storage network on {}{}", log_name, *ifname,
                     addrs.empty() ? std::string{", addresses from router advertisements"} : addrs);
        // The storage target (task 17), on the same interface, when hull
        // names this storage VM as the host's (ak.target=1).
        if (b->target) {
            auto t = ak::oar::blk::configure_storage_target(*ifname);
            if (!t) {
                return std::unexpected("storage target address: " + t.error());
            }
            o.targets = proto::storage_vm_targets;
            o.target_address = std::string{proto::storage_target_ip_text};
            if (t->ipv6) {
                o.target_address6 = std::string{proto::storage_target_ip6_text};
            }
            std::println(
                stderr, "{}: storage target {}{}, {} target function(s)", log_name,
                proto::storage_target_ip_text,
                t->ipv6 ? std::format(" and {}", proto::storage_target_ip6_text) : std::string{},
                o.targets);
        }
    } else if (!b->ips.empty()) {
        return std::unexpected(std::string{"storage network: no single Ethernet interface"});
    } else {
        std::println(stderr, "{}: no storage network function", log_name);
    }
    // Image volumes: the chunk cache in the VM's memory; the stores come
    // from helm over the sideband (image_stores, task 6d), never from the
    // image, so the role takes image volumes once helm has sent some.
    o.image_cache = std::string{boot_run_dir} + "/image-cache";
    o.image_cache_bytes = boot_image_cache_bytes;
    std::filesystem::create_directories(o.image_cache, ec);
    if (ec) {
        return std::unexpected(std::format("{}: {}", o.image_cache, ec.message()));
    }
    if (b->server_id) {
        const auto keys = ak::hull::parse_controller_keys(sb::compiled_storage_controller_keys());
        const std::string_view ca = sb::compiled_storage_ca();
        if (!keys || keys->empty() || ca.empty()) {
            std::println(stderr,
                         "{}: this image has no controller keys or storage CA: no network volumes",
                         log_name);
        } else {
            o.server_id = b->server_id;
            o.keys = *keys;
            o.storage_ca_pem = std::string{ca};
            o.storage_ca = "(compiled in)";
            // Nothing in the storage VM persists: a new key each boot,
            // enrolled again through helm.
            o.storage_key = std::string{boot_run_dir} + "/storage.key";
            o.storage_cert = std::string{boot_run_dir} + "/storage.crt";
        }
    }
    return {};
}

// A connected stream to the host's notify port, or -1.
auto dial_host(std::uint32_t port) -> int {
    const int fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_vm addr{};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = proto::storage_vm_host_cid;
    addr.svm_port = port;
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

struct NetworkVolumes {
    ak::oar::blk::VerifyConfig verify;
    std::optional<ak::tls::RoleIdentity> identity;
};

// The controller-key check and the storage identity; what failed.
auto network_volumes(const Options& o) -> std::expected<NetworkVolumes, std::string> {
    auto keys = ak::hull::make_controller_verifier(o.keys, std::nullopt);
    if (!keys) {
        return std::unexpected(std::string{"controller keys: "} +
                               ak::hull::to_string(keys.error()));
    }
    const auto ca = o.storage_ca_pem.empty() ? slurp(o.storage_ca)
                                             : std::optional<std::string>{o.storage_ca_pem};
    if (!ca) {
        return std::unexpected(o.storage_ca + ": unreadable");
    }
    auto opened = ak::tls::RoleIdentity::open({.key_path = o.storage_key,
                                               .cert_path = o.storage_cert,
                                               .ca_pem = *ca,
                                               .server_id = *o.server_id,
                                               .common_name = "oar-blk",
                                               .addresses = {}});
    if (!opened) {
        return std::unexpected(std::string{"storage identity: "} +
                               ak::tls::to_string(opened.error()));
    }
    auto verifier = std::make_shared<ak::hull::SignatureVerifier>(std::move(*keys));
    NetworkVolumes n;
    n.verify = [verifier](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                          std::uint16_t key_id) {
        return verifier->verify(msg, sig, key_id).has_value();
    };
    n.identity = std::move(*opened);
    return n;
}

// Image volumes' stores and their shared chunk cache; they outlive the
// service.
struct ImageVolumes {
    std::unique_ptr<ak::objstore::ChunkCache> cache;
    std::map<std::uint16_t, ak::oar::blk::LoadedImageStore> loaded;
    ak::oar::blk::ImageSources sources;
};

// What failed.
auto image_volumes(const Options& o, ImageVolumes& out) -> std::expected<void, std::string> {
    if (o.image_cache.empty()) {
        return {};
    }
    auto c = ak::objstore::ChunkCache::create(o.image_cache, o.image_cache_bytes);
    if (!c) {
        return std::unexpected(
            std::format("image cache {}: {}", o.image_cache, std::strerror(c.error())));
    }
    out.cache = std::move(*c);
    for (const auto& [id, path] : o.image_stores) {
        auto loaded = ak::oar::blk::load_image_store(path);
        if (!loaded) {
            return std::unexpected(std::format("image store {}: {}", id, loaded.error()));
        }
        auto& l = out.loaded.emplace(id, std::move(*loaded)).first->second;
        out.sources.stores[id] = {
            .store = l.store.get(), .fetcher = l.fetcher.get(), .prefix = l.prefix};
    }
    out.sources.cache = out.cache.get();
    return {};
}

// hull's heartbeat (task 11, Requirement 7.1): one byte per interval on
// the heartbeat port, each only after a message has gone round the SPDK
// reactor, so a wedged reactor, not just a dead process, stops the beat
// and hull fences the VM. Redials whenever the connection drops.
auto heartbeat(const std::atomic<bool>& stop, spdk_thread* app) -> void {
    using Clock = std::chrono::steady_clock;
    constexpr auto interval = std::chrono::milliseconds{proto::storage_vm_heartbeat_interval_ms};
    constexpr auto step = std::chrono::milliseconds{100};
    int fd = -1;
    auto next = Clock::now();
    while (!stop.load()) {
        if (const auto now = Clock::now(); now < next) {
            std::this_thread::sleep_for(std::min<Clock::duration>(step, next - now));
            continue;
        }
        next += interval;
        // The message may run after this gives up waiting: it owns the promise.
        auto round = std::make_shared<std::promise<void>>();
        auto done = round->get_future();
        auto* held = new std::shared_ptr<std::promise<void>>(round);
        if (spdk_thread_send_msg(
                app,
                [](void* arg) {
                    auto* p = static_cast<std::shared_ptr<std::promise<void>>*>(arg);
                    (*p)->set_value();
                    delete p;
                },
                held) != 0) {
            delete held;
            continue;
        }
        if (done.wait_for(interval) != std::future_status::ready) {
            continue;  // the reactor did not answer: no beat
        }
        if (fd < 0) {
            fd = dial_host(proto::storage_vm_heartbeat_port);
        }
        const std::byte beat{1};
        if (fd >= 0 && ::send(fd, &beat, 1, MSG_NOSIGNAL) != 1) {
            ::close(fd);
            fd = -1;
        }
    }
    if (fd >= 0) {
        ::close(fd);
    }
}

// The control thread: everything but SPDK's own reactor.
auto control(Context& ctx, spdk_thread* app) -> void {
    const Options& o = ctx.opts;
    int notify = -1;
    if (o.notify) {
        // hull listens once it has the storage VM up; until then, retry.
        std::println(stderr, "{}: dialling hull's notify port {}", log_name,
                     proto::storage_vm_notify_port);
        while (!ctx.stop.load() && (notify = dial_host(proto::storage_vm_notify_port)) < 0) {
            std::this_thread::sleep_for(std::chrono::seconds{1});
        }
    }
    // The heartbeat, for as long as the control thread serves.
    std::atomic<bool> beat_stop{false};
    std::thread beats;
    if (o.notify) {
        beats = std::thread{[&beat_stop, app] { heartbeat(beat_stop, app); }};
    }
    // Network volumes: the controller keys and the storage identity.
    ak::oar::blk::VerifyConfig verify;
    std::optional<ak::tls::RoleIdentity> identity;
    if (o.server_id && !ctx.stop.load()) {
        auto network = network_volumes(o);
        if (!network) {
            std::println(stderr, "{}: network volumes: {}", log_name, network.error());
            ctx.exit_code = EXIT_FAILURE;
            ctx.stop.store(true);
        } else {
            verify = std::move(network->verify);
            identity = std::move(network->identity);
            if (!identity->ready()) {
                std::println(stderr, "{}: no storage certificate yet: waiting for enrollment",
                             log_name);
            }
            // A hold or khold that hangs up mid-write must not end the process.
            static_cast<void>(std::signal(SIGPIPE, SIG_IGN));
        }
    }
    ImageVolumes images;
    if (!ctx.stop.load()) {
        if (auto ok = image_volumes(o, images); !ok) {
            std::println(stderr, "{}: {}", log_name, ok.error());
            ctx.exit_code = EXIT_FAILURE;
            ctx.stop.store(true);
        }
    }
    if (!ctx.stop.load()) {
        auto service = sb::StorageVmService::start(
            {.functions = o.functions,
             .queue_cap = o.queues,
             .drives = o.drives,
             .format_drives = o.format_drives,
             .found_drives = o.found_drives,
             .format_blank = o.format_blank,
             .endpoints = {.pci_root = o.pci_root,
                           .notify_fd = notify,
                           .vsock = true,
                           .socket_dir = {},
                           .log =
                               [](const std::string& line) {
                                   std::println(stderr, "ak-storage-vm: {}", line);
                               }},
             .link = {.address = {.local_addr = static_cast<std::uint8_t>(*o.addr),
                                  .peer_addr = static_cast<std::uint8_t>(*o.helm_addr),
                                  .local_eid = static_cast<std::uint8_t>(*o.eid),
                                  .peer_eid = static_cast<std::uint8_t>(*o.helm_eid)},
                      .mtu = ak::helm::mctp::baseline_mtu,
                      .timeout = {}},
             .server_id = o.server_id.value_or(0),
             .verify_config = std::move(verify),
             .identity = identity ? &*identity : nullptr,
             .images = images.sources,
             .targets = o.targets,
             .target_address = o.target_address,
             .target_address6 = o.target_address6,
             .ether_sideband = o.ether_sideband},
            app);
        const int listener = service ? listen_sideband(o.sideband_unix) : -1;
        if (service) {
            for (const auto& d : (*service)->unassigned_drives()) {
                std::println(stderr, "{}: drive {}: held, not formatted", log_name, d);
            }
            for (const auto& d : (*service)->formatted_drives()) {
                std::println(stderr, "{}: drive {}: formatted", log_name, d);
            }
        }
        if (!service) {
            std::println(stderr, "{}: {}", log_name, service.error());
            ctx.exit_code = EXIT_FAILURE;
        } else if (listener < 0) {
            std::println(stderr, "{}: sideband listen: {}", log_name, std::strerror(errno));
            ctx.exit_code = EXIT_FAILURE;
        } else {
            std::println(stderr, "{}: {} function(s), {} drive(s), {} image store(s), serving",
                         log_name, o.functions, (*service)->store_count(), o.image_stores.size());
            (*service)->serve(listener, ctx.stop, [&notify] {
                if (notify < 0 || !hung_up(notify)) {
                    return;
                }
                // Keep the descriptor number the controllers were given.
                if (const int fresh = dial_host(proto::storage_vm_notify_port); fresh >= 0) {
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
    beat_stop.store(true);
    if (beats.joinable()) {
        beats.join();  // before the reactor stops: its last round trip may be out
    }
    static_cast<void>(spdk_thread_send_msg(app, [](void* /*arg*/) { spdk_app_stop(0); }, nullptr));
}

auto started(void* arg) -> void {
    auto* ctx = static_cast<Context*>(arg);
    spdk_thread* app = spdk_get_thread();
    // What SPDK's configuration attached: the drives, as SPDK sees them.
    for (spdk_bdev* b = spdk_bdev_first(); b != nullptr; b = spdk_bdev_next(b)) {
        std::println(stderr, "{}: bdev {}: {} blocks of {} bytes", log_name, spdk_bdev_get_name(b),
                     spdk_bdev_get_num_blocks(b), spdk_bdev_get_block_size(b));
    }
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
    if (opts->boot) {
        if (auto ok = boot(*opts); !ok) {
            std::println(stderr, "{}: {}", log_name, ok.error());
            return EXIT_FAILURE;
        }
    }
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
    // No trace buffer: it is a POSIX shared memory object, and the storage
    // VM image has no /dev/shm (nor anything that would read it).
    sopts.num_entries = 0;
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
