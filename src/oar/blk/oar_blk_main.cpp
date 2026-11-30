// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-oar-blk: the storage role for harbor (.kiro/specs/oar-blk-data-plane/
// task 6). virtio-blk functions served over vfio-user, volumes as files,
// driven by helm over its sideband socket.
//
//   ak-oar-blk --volumes DIR --sideband PATH --addr A --helm-addr A
//              --eid E --helm-eid E --function SOCKET [--function SOCKET ...]
//              [--queues N]
//              [--image-cache DIR [--image-cache-bytes N] --image-store ID=PATH ...]
//              [--server-id N --controller-key ID:HEX [--controller-key ID:HEX ...]
//               --storage-ca FILE --storage-cert FILE --storage-key FILE]
//
// Function i is the i-th --function: L0 QEMU attaches to its socket with
// vfio-user-pci when the L1 host boots, and the L1 host binds it to
// vfio-pci for hull to hand to an L2 guest. Between attachments it is an
// empty disk with no key (BlkRole's placeholder).
//
// The sideband is helm's: this process listens on PATH (SOCK_SEQPACKET;
// the path must not exist, or be a stale socket, which is removed) and
// serves one helm connection at a time with BlkRole. --addr/--eid are
// this board's bus address and EID, --helm-addr/--helm-eid helm's, as in
// helm's `slot` directive. If helm goes away the process listens again.
//
// Image volumes (task 13): each --image-store names an object store by the
// ID helm's create_volume uses (1..65535) and the file that configures it
// (image_store_config.hpp); a file holding a secret key must not be
// readable by group or others. --image-cache is the directory for the
// chunk cache all image volumes share (one unlinked file per image, so
// nothing survives the process), --image-cache-bytes its budget (default
// 1 GiB). Overlays go in the volume directory, also as unlinked files.
//
// Network volumes (block-volume-service task 12): --server-id is this
// server, each --controller-key a controller key ID and its Ed25519 public
// key in 64 hex digits (a volume's ReplicaConfig must verify under one),
// and --storage-ca/--storage-cert/--storage-key the storage identity the
// role presents to hold roles. All of them or none: without them the role
// takes no network volumes. The role enrolls: --storage-key is its own
// key, created (0600) if the file does not exist, and --storage-cert where
// it keeps the certificate (carrying urn:antikythera:server:N) the
// controller's CA issues for it, asked for through helm and checked
// against --storage-ca, the server and the key. A --storage-cert that
// already passes is used at once; until one does, network attachments
// are refused. --cell-id N (kythira fleet-cells Requirement 5), with the
// network volume options, also trusts the keys the root keys certify for
// cell N, delivered by helm as cell key frames (hull/cell_keys.hpp).
//
// Volume keys arrive only over the sideband and live only in each
// function's locked key slot; the process disables core dumps and ptrace
// before it starts serving.

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <map>
#include <functional>
#include <memory>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <vector>

#include <poll.h>
#include <sys/stat.h>

#include "helm/oar_link.hpp"
#include "helm/sideband_binding.hpp"
#include "hull/cell_keys.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/blk/blk_role.hpp"
#include "objstore/chunk_cache.hpp"
#include "objstore/fetcher.hpp"
#include "objstore/image_store_config.hpp"
#include "objstore/s3_object_store.hpp"
#include "oar/blk/key_slot.hpp"
#include "oar/vfu/virtio_binding.hpp"
#include "tls/role_identity.hpp"

namespace {

namespace blk = ak::oar::blk;
namespace objstore = ak::objstore;
namespace helm = ak::helm;

constexpr std::string_view arg_volumes = "--volumes";
constexpr std::string_view arg_sideband = "--sideband";
constexpr std::string_view arg_addr = "--addr";
constexpr std::string_view arg_helm_addr = "--helm-addr";
constexpr std::string_view arg_eid = "--eid";
constexpr std::string_view arg_helm_eid = "--helm-eid";
constexpr std::string_view arg_function = "--function";
constexpr std::string_view arg_queues = "--queues";
constexpr std::string_view arg_image_cache = "--image-cache";
constexpr std::string_view arg_image_cache_bytes = "--image-cache-bytes";
constexpr std::string_view arg_image_store = "--image-store";
constexpr std::string_view arg_server_id = "--server-id";
constexpr std::string_view arg_controller_key = "--controller-key";
constexpr std::string_view arg_storage_ca = "--storage-ca";
constexpr std::string_view arg_storage_cert = "--storage-cert";
constexpr std::string_view arg_storage_key = "--storage-key";
constexpr std::size_t key_hex_digits = 2 * ak::hull::ed25519_public_key_size;
constexpr int base_hex = 16;
constexpr std::uint64_t default_image_cache_bytes = std::uint64_t{1} << 30U;
constexpr std::uint64_t max_store_id = 0xFFFF;
constexpr mode_t group_other_bits = 077;
constexpr std::string_view log_name = "ak-oar-blk";
constexpr int base_auto = 0;
constexpr int poll_forever = -1;
constexpr int poll_now = 0;
constexpr std::uint64_t max_bus_addr = 0x7F;
constexpr std::uint64_t max_eid = 0xFE;
constexpr std::uint64_t max_queues = 64;
constexpr int exit_usage = 2;
constexpr auto no_wait = std::chrono::milliseconds{0};

auto usage() -> int {
    std::println(stderr,
                 "usage: {} {} DIR {} PATH {} A {} A {} E {} E {} SOCKET [{} SOCKET ...] [{} N]\n"
                 "       [{} DIR [{} N] {} ID=PATH ...]\n"
                 "       [{} N {} ID:HEX [{} ID:HEX ...] {} FILE {} FILE {} FILE [--cell-id N]]\n"
                 "       [--serial TEXT [--firmware TEXT] [--drive-serial SERIAL:BYTES ...]]",
                 log_name, arg_volumes, arg_sideband, arg_addr, arg_helm_addr, arg_eid,
                 arg_helm_eid, arg_function, arg_function, arg_queues, arg_image_cache,
                 arg_image_cache_bytes, arg_image_store, arg_server_id, arg_controller_key,
                 arg_controller_key, arg_storage_ca, arg_storage_cert, arg_storage_key);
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

// One function's vfio-user context, as BlkRole drives it: bound with the
// placeholder, retargeted to each attachment.
class VfuTransport final : public blk::FunctionTransport {
public:
    explicit VfuTransport(std::unique_ptr<ak::oar::vfu::VirtioBinding> binding)
        : _binding{std::move(binding)} {}

    [[nodiscard]] auto memory() -> const ak::oar::virtio::GuestMemory& override {
        return _binding->memory();
    }
    [[nodiscard]] auto interrupts() -> ak::oar::virtio::InterruptSink& override {
        return *_binding;
    }
    [[nodiscard]] auto serve(ak::oar::virtio::PciFunction& function, std::function<void()> on_flr)
        -> std::expected<void, std::string> override {
        auto ok = _bound ? _binding->retarget(function) : _binding->bind(function);
        if (!ok) {
            return ok;
        }
        _bound = true;
        _binding->set_reset_handler(std::move(on_flr));
        return {};
    }

    [[nodiscard]] auto binding() -> ak::oar::vfu::VirtioBinding& { return *_binding; }
    bool attached{false};

private:
    std::unique_ptr<ak::oar::vfu::VirtioBinding> _binding;
    bool _bound{false};
};

// A stale socket from an earlier run may be removed; anything else at the
// path is left alone and refused by SocketListener::bind.
auto remove_stale_socket(const std::string& path) -> void {
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
        std::filesystem::remove(path);
    }
}

// ID:HEX, the key in 64 hex digits.
auto parse_controller_key(std::string_view s) -> std::optional<ak::hull::ControllerKey> {
    const auto colon = s.find(':');
    if (colon == std::string_view::npos) {
        return std::nullopt;
    }
    const auto id = parse_u64(s.substr(0, colon), UINT16_MAX);
    const std::string_view hex = s.substr(colon + 1);
    if (!id || hex.size() != key_hex_digits) {
        return std::nullopt;
    }
    ak::hull::ControllerKey key{.id = static_cast<ak::hull::KeyId>(*id), .key = {}};
    for (std::size_t i = 0; i < key.key.size(); ++i) {
        const std::string_view pair = hex.substr(2 * i, 2);
        std::uint8_t b = 0;
        const auto [p, ec] = std::from_chars(pair.data(), pair.data() + pair.size(), b, base_hex);
        if (ec != std::errc{} || p != pair.data() + pair.size()) {
            return std::nullopt;
        }
        key.key[i] = std::byte{b};
    }
    return key;
}

auto read_text(const std::string& path) -> std::optional<std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

struct Options {
    std::string volumes;
    std::string sideband;
    std::vector<std::string> functions;
    std::optional<std::uint64_t> addr;
    std::optional<std::uint64_t> helm_addr;
    std::optional<std::uint64_t> eid;
    std::optional<std::uint64_t> helm_eid;
    std::uint64_t queues{1};
    std::string image_cache;
    std::uint64_t image_cache_bytes{default_image_cache_bytes};
    std::map<std::uint16_t, std::string> image_stores;
    std::optional<std::uint64_t> server_id;
    std::vector<ak::hull::ControllerKey> keys;
    std::optional<std::uint32_t> cell;  // --cell-id: trust this cell's keys
    std::string storage_ca;
    std::string storage_cert;
    std::string storage_key;
    ak::helm::oar::RoleIdentity identity;  // --serial, --firmware, --drive-serial
    bool has_identity{false};
};

auto parse(int argc, char** argv) -> std::optional<Options> {
    Options o;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (i + 1 >= argc) {
            return std::nullopt;
        }
        const std::string_view value{argv[++i]};
        if (arg == arg_volumes) {
            o.volumes = value;
        } else if (arg == arg_sideband) {
            o.sideband = value;
        } else if (arg == arg_function) {
            o.functions.emplace_back(value);
        } else if (arg == arg_addr) {
            o.addr = parse_u64(value, max_bus_addr);
        } else if (arg == arg_helm_addr) {
            o.helm_addr = parse_u64(value, max_bus_addr);
        } else if (arg == arg_eid) {
            o.eid = parse_u64(value, max_eid);
        } else if (arg == arg_helm_eid) {
            o.helm_eid = parse_u64(value, max_eid);
        } else if (arg == arg_queues) {
            auto q = parse_u64(value, max_queues);
            if (!q || *q == 0) {
                return std::nullopt;
            }
            o.queues = *q;
        } else if (arg == arg_image_cache) {
            o.image_cache = value;
        } else if (arg == arg_image_cache_bytes) {
            auto n = parse_u64(value, UINT64_MAX);
            if (!n || *n == 0) {
                return std::nullopt;
            }
            o.image_cache_bytes = *n;
        } else if (arg == arg_image_store) {
            const auto eq = value.find('=');
            const auto id = parse_u64(value.substr(0, eq), max_store_id);
            if (eq == std::string_view::npos || !id || *id == 0 || eq + 1 == value.size() ||
                !o.image_stores.emplace(static_cast<std::uint16_t>(*id), value.substr(eq + 1))
                     .second) {
                return std::nullopt;
            }
        } else if (arg == arg_server_id) {
            auto id = parse_u64(value, UINT64_MAX);
            if (!id || *id == 0) {
                return std::nullopt;
            }
            o.server_id = id;
        } else if (const auto cell = ak::hull::parse_cell_option(arg, value, o.cell)) {
            if (!*cell) {
                return std::nullopt;
            }
        } else if (arg == arg_controller_key) {
            auto key = parse_controller_key(value);
            if (!key) {
                return std::nullopt;
            }
            o.keys.push_back(*key);
        } else if (arg == arg_storage_ca) {
            o.storage_ca = value;
        } else if (arg == arg_storage_cert) {
            o.storage_cert = value;
        } else if (arg == arg_storage_key) {
            o.storage_key = value;
        } else if (const auto taken =
                       ak::helm::oar::parse_identity_option(arg, value, o.identity)) {
            if (!*taken) {
                return std::nullopt;
            }
            o.has_identity = true;
        } else {
            return std::nullopt;
        }
    }
    // An identity needs at least --serial.
    if (o.has_identity && !ak::helm::oar::valid_role_identity(o.identity)) {
        return std::nullopt;
    }
    if (o.volumes.empty() || o.sideband.empty() || o.functions.empty() || !o.addr || !o.helm_addr ||
        !o.eid || !o.helm_eid || o.image_stores.empty() != o.image_cache.empty()) {
        return std::nullopt;
    }
    // Network volumes: every one of these, or none.
    const bool any = o.server_id || !o.keys.empty() || !o.storage_ca.empty() ||
                     !o.storage_cert.empty() || !o.storage_key.empty();
    const bool all = o.server_id && !o.keys.empty() && !o.storage_ca.empty() &&
                     !o.storage_cert.empty() && !o.storage_key.empty();
    if (any != all) {
        return std::nullopt;
    }
    // Cell keys need root keys to certify them.
    if (o.cell && o.keys.empty()) {
        return std::nullopt;
    }
    return o;
}

// One configured image store and the fetcher in front of it.
struct LoadedStore {
    std::unique_ptr<objstore::S3ObjectStore> store;
    std::unique_ptr<objstore::Fetcher> fetcher;
    std::string prefix;
};

auto load_store(const std::string& path) -> std::expected<LoadedStore, std::string> {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return std::unexpected(std::format("{}: {}", path, std::strerror(errno)));
    }
    std::ifstream in{path};
    if (!in) {
        return std::unexpected(std::format("{}: cannot read", path));
    }
    const std::string text{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    auto cfg = objstore::parse_image_store_config(text);
    if (!cfg) {
        return std::unexpected(std::format("{}: {}", path, cfg.error()));
    }
    if (cfg->s3.credentials && (st.st_mode & group_other_bits) != 0) {
        return std::unexpected(
            std::format("{}: holds a secret key but is readable by group or others", path));
    }
    auto store = objstore::S3ObjectStore::create(std::move(cfg->s3));
    if (!store) {
        return std::unexpected(std::format("{}: {}", path, objstore::to_string(store.error())));
    }
    LoadedStore out{.store = std::move(*store), .fetcher = nullptr, .prefix = cfg->prefix};
    out.fetcher = objstore::Fetcher::create(*out.store, objstore::FetcherConfig{});
    return out;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto opts = parse(argc, argv);
    if (!opts) {
        return usage();
    }
    if (auto hardened = blk::harden_process(); !hardened) {
        std::println(stderr, "{}: {}", log_name, blk::to_string(hardened.error()));
        return EXIT_FAILURE;
    }

    std::vector<std::unique_ptr<VfuTransport>> transports;
    std::vector<blk::FunctionTransport*> raw;
    for (std::size_t i = 0; i < opts->functions.size(); ++i) {
        auto b = ak::oar::vfu::VirtioBinding::create(opts->functions[i],
                                                     std::format("{}[fn {}]", log_name, i));
        if (!b) {
            std::println(stderr, "{}: function {}: {}", log_name, i, b.error());
            return EXIT_FAILURE;
        }
        transports.push_back(std::make_unique<VfuTransport>(std::move(*b)));
        raw.push_back(transports.back().get());
    }
    // Image stores, their fetchers and the cache outlive the role.
    std::map<std::uint16_t, LoadedStore> stores;
    std::map<std::uint16_t, blk::ImageStore> image_stores;
    std::unique_ptr<objstore::ChunkCache> cache;
    if (!opts->image_cache.empty()) {
        auto c = objstore::ChunkCache::create(opts->image_cache, opts->image_cache_bytes);
        if (!c) {
            std::println(stderr, "{}: image cache {}: {}", log_name, opts->image_cache,
                         std::strerror(c.error()));
            return EXIT_FAILURE;
        }
        cache = std::move(*c);
        for (const auto& [id, path] : opts->image_stores) {
            auto loaded = load_store(path);
            if (!loaded) {
                std::println(stderr, "{}: image store {}: {}", log_name, id, loaded.error());
                return EXIT_FAILURE;
            }
            auto& l = stores.emplace(id, std::move(*loaded)).first->second;
            image_stores[id] = {
                .store = l.store.get(), .fetcher = l.fetcher.get(), .prefix = l.prefix};
        }
    }
    // Network volumes.
    std::function<bool(std::span<const std::byte>, std::span<const std::byte, 64>, std::uint16_t)>
        verify;
    std::optional<ak::tls::Config> storage_tls;
    std::optional<ak::tls::RoleIdentity> identity;
    std::shared_ptr<ak::hull::SignatureVerifier> cell_verifier;
    if (opts->server_id) {
        auto keys = ak::hull::make_controller_verifier(opts->keys, opts->cell);
        if (!keys) {
            std::println(stderr, "{}: controller keys: {}", log_name,
                         ak::hull::to_string(keys.error()));
            return exit_usage;
        }
        auto verifier = std::make_shared<ak::hull::SignatureVerifier>(std::move(*keys));
        cell_verifier = verifier;
        verify = [verifier](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                            std::uint16_t key_id) {
            return verifier->verify(msg, sig, key_id).has_value();
        };
        const auto ca = read_text(opts->storage_ca);
        if (!ca) {
            std::println(stderr, "{}: cannot read the storage CA", log_name);
            return EXIT_FAILURE;
        }
        auto opened = ak::tls::RoleIdentity::open({.key_path = opts->storage_key,
                                                   .cert_path = opts->storage_cert,
                                                   .ca_pem = *ca,
                                                   .server_id = *opts->server_id,
                                                   .common_name = "oar-blk",
                                                   .addresses = {}});
        if (!opened) {
            std::println(stderr, "{}: storage identity: {}", log_name,
                         ak::tls::to_string(opened.error()));
            return EXIT_FAILURE;
        }
        identity = std::move(*opened);
        storage_tls = identity->config(ak::tls::Role::client);
        if (!storage_tls) {
            std::println(stderr, "{}: no storage certificate yet: waiting for enrollment",
                         log_name);
        }
        // A hold that hangs up mid-write must not end the process.
        static_cast<void>(std::signal(SIGPIPE, SIG_IGN));
    }
    const blk::RoleConfig defaults;
    auto role =
        blk::BlkRole::create({.volume_dir = opts->volumes,
                              .num_queues = static_cast<std::uint16_t>(opts->queues),
                              .queue_size = blk::BlkParams{}.queue_size,
                              .seg_max = blk::VolumeGeometry{}.seg_max,
                              .max_transfer_bytes = blk::VolumeGeometry{}.max_transfer_bytes,
                              .budget = blk::BlkParams{}.budget,
                              .image_stores = std::move(image_stores),
                              .image_cache = cache.get(),
                              .overlay_dir = {},
                              .overlay_limit_bytes = 0,
                              .max_readahead_chunks = defaults.max_readahead_chunks,
                              .image_max_in_flight = defaults.image_max_in_flight,
                              .manifest_deadline = defaults.manifest_deadline,
                              .server_id = opts->server_id.value_or(0),
                              .verify_config = std::move(verify),
                              .storage_tls = std::move(storage_tls),
                              .initiator = defaults.initiator,
                              .khold_initiator = defaults.khold_initiator,
                              .max_trim_bytes = defaults.max_trim_bytes,
                              .clock = {}},
                             raw);
    if (!role) {
        std::println(stderr, "{}: {}", log_name, role.error());
        return EXIT_FAILURE;
    }
    if (opts->has_identity) {
        (*role)->set_identity(opts->identity);
    }
    if (cell_verifier && opts->cell) {
        (*role)->set_cell_key_sink(ak::hull::cell_key_sink(cell_verifier));
    }
    std::optional<helm::RoleEnrollment> enrollment;
    if (identity) {
        enrollment.emplace(*identity, helm::oar::Role::blk, ak::tls::Role::client,
                           [&role](const ak::tls::Config& cfg) {
                               (*role)->set_storage_tls(cfg);
                               std::println(stderr, "{}: storage certificate installed", log_name);
                               return true;
                           });
        (*role)->set_enrollment(*enrollment);
    }

    remove_stale_socket(opts->sideband);
    auto listener = helm::SocketListener::bind(opts->sideband);
    if (!listener) {
        std::println(stderr, "{}: listen on {}: {}", log_name, opts->sideband,
                     helm::to_string(listener.error()));
        return EXIT_FAILURE;
    }
    const helm::LinkConfig link{
        .address = {.local_addr = static_cast<std::uint8_t>(*opts->addr),
                    .peer_addr = static_cast<std::uint8_t>(*opts->helm_addr),
                    .local_eid = static_cast<std::uint8_t>(*opts->eid),
                    .peer_eid = static_cast<std::uint8_t>(*opts->helm_eid)},
        .mtu = helm::mctp::baseline_mtu,
        .timeout = {}};
    std::unique_ptr<helm::SocketBinding> sideband;
    std::unique_ptr<helm::OarEndpoint> endpoint;
    std::println(stderr, "{}: {} function(s), volumes in {}, {} image store(s), sideband {}",
                 log_name, transports.size(), opts->volumes, stores.size(), opts->sideband);

    bool more = false;
    for (;;) {
        // [0] the sideband (or its listener), then one entry per function,
        // then the backends' wake descriptors: a backend completing later
        // than its submit wakes the loop, and poll() below runs it.
        std::vector<pollfd> fds(1 + transports.size());
        fds[0] = {
            .fd = sideband ? sideband->fd() : (*listener)->fd(), .events = POLLIN, .revents = 0};
        for (std::size_t i = 0; i < transports.size(); ++i) {
            fds[i + 1] = {.fd = transports[i]->binding().poll_fd(), .events = POLLIN, .revents = 0};
        }
        for (const int fd : (*role)->wake_fds()) {
            fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
        }
        if (::poll(fds.data(), fds.size(), more ? poll_now : poll_forever) < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::println(stderr, "{}: poll: {}", log_name, std::strerror(errno));
            return EXIT_FAILURE;
        }

        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (!sideband) {
                auto accepted = (*listener)->accept(no_wait);
                if (accepted) {
                    sideband = std::move(*accepted);
                    endpoint = std::make_unique<helm::OarEndpoint>(*sideband, link);
                    std::println(stderr, "{}: helm connected", log_name);
                }
            } else {
                // Drain what arrived; each call takes one packet.
                for (;;) {
                    auto r = endpoint->serve_one(**role, no_wait);
                    if (r) {
                        continue;
                    }
                    if (r.error() != helm::BindingError::timed_out) {
                        std::println(stderr, "{}: helm sideband: {}", log_name,
                                     helm::to_string(r.error()));
                        endpoint.reset();
                        sideband.reset();
                    }
                    break;
                }
            }
        }

        for (std::size_t i = 0; i < transports.size(); ++i) {
            VfuTransport& t = *transports[i];
            if (!t.attached) {
                auto a = t.binding().attach();
                if (!a) {
                    std::println(stderr, "{}: function {}: {}", log_name, i, a.error());
                    return EXIT_FAILURE;
                }
                t.attached = *a;
                continue;
            }
            if ((fds[i + 1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                auto r = t.binding().run();
                if (!r) {
                    std::println(stderr, "{}: function {}: {}", log_name, i, r.error());
                    return EXIT_FAILURE;
                }
                t.attached = *r;
            }
        }
        more = (*role)->poll();
    }
}
