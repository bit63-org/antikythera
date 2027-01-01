// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/storage_vm_service.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <spdk/thread.h>

#include "helm/mctp.hpp"
#include "helm/sideband_ethernet.hpp"
#include "helm/sideband_frame.hpp"
#include "helm/vsock_binding.hpp"
#include "helm/vsock_link.hpp"
#include "oar/blk/drive_health.hpp"
#include "oar/blk/spdk/drive_admin.hpp"

namespace ak::oar::blk::spdk {

namespace {

using namespace std::chrono_literals;

// Runs `op(finish)` on the app thread and returns what it finished with.
template<typename T, typename Op> auto await(const SpdkRun& run, Op op) -> T {
    std::optional<T> out;
    run([&](std::move_only_function<void()> done) {
        op([&out, d = std::move(done)](T v) mutable {
            out.emplace(std::move(v));
            d();
        });
    });
    return std::move(*out);
}

using StoreResult = std::expected<std::unique_ptr<VolumeStore>, int>;

auto drive_erased(const SpdkRun& run, const std::string& bdev) -> Erased {
    return await<Erased>(run, [&bdev](auto finish) {
        auto admin = DriveAdmin::open(bdev);
        if (!admin) {
            finish(Erased{.erased = false, .why = "no admin queue"});
            return;
        }
        DriveAdmin* a = admin->get();
        auto held = std::make_shared<std::unique_ptr<DriveAdmin>>(std::move(*admin));
        a->sanitize_status([held, finish = std::move(finish)](auto status) mutable {
            Erased e = erased_verdict(status);
            // Not destroyed inside its own callback: on the next message.
            auto* keep = new std::shared_ptr<std::unique_ptr<DriveAdmin>>(std::move(held));
            if (spdk_thread_send_msg(
                    spdk_get_thread(),
                    [](void* arg) {
                        delete static_cast<std::shared_ptr<std::unique_ptr<DriveAdmin>>*>(arg);
                    },
                    keep) != 0) {
                // Cannot happen on a live app thread; keep it rather than
                // destroy it under its callback.
                static_cast<void>(keep);
            }
            finish(std::move(e));
        });
    });
}

}  // namespace

auto erased_verdict(const std::expected<SanitizeStatus, DriveAdminFailure>& status) -> Erased {
    if (!status) {
        return {.erased = false,
                .why = status.error().kind == DriveAdminFailure::Kind::command_failed
                           ? "no sanitize status log"
                           : "sanitize status unreadable"};
    }
    if (status->state == SanitizeState::in_progress) {
        return {.erased = false, .why = "a sanitize is running"};
    }
    if (!status->global_data_erased) {
        return {.erased = false, .why = "holds data"};
    }
    return {.erased = true, .why = "erased"};
}

auto StorageVmService::start(StorageVmServiceConfig config, spdk_thread* app) -> Started {
    if (config.functions == 0 || config.functions > max_storage_functions) {
        return std::unexpected(
            std::format("functions: {} (1 to {})", config.functions, max_storage_functions));
    }
    const SpdkRun run = run_on(app);
    const auto cap = config.queue_cap;
    if (auto t = await<TransportAdded>(
            run, [cap](auto finish) { add_vfio_user_transport(cap, std::move(finish)); });
        !t && t.error().kind != TransportFailure::Kind::exists) {
        return std::unexpected(
            std::format("vfio-user transport: {} ({})", to_string(t.error().kind), t.error().rc));
    }
    if (config.targets != 0) {
        if (auto t = await<TransportAdded>(
                run, [cap](auto finish) { add_tcp_transport(cap, std::move(finish)); });
            !t && t.error().kind != TransportFailure::Kind::exists) {
            return std::unexpected(
                std::format("TCP transport: {} ({})", to_string(t.error().kind), t.error().rc));
        }
    }
    std::vector<std::unique_ptr<VolumeStore>> stores;
    // Unload what was loaded if a later step fails.
    const auto unload_all = [&run, &stores] {
        for (auto& s : stores) {
            static_cast<void>(await<int>(
                run, [&s](auto finish) { VolumeStore::unload(std::move(s), std::move(finish)); }));
        }
        stores.clear();
    };
    for (const auto& drive : config.drives) {
        auto r = await<StoreResult>(
            run, [&drive](auto finish) { VolumeStore::load(drive, std::move(finish)); });
        if (!r) {
            unload_all();
            return std::unexpected(std::format("drive {}: no volume store ({})", drive, r.error()));
        }
        stores.push_back(std::move(*r));
    }
    std::vector<std::string> unassigned;
    std::vector<std::string> formatted;
    // Drives the storage VM found itself (ak-storage-vm --boot), which are
    // the drives hull's storage-vm-drive lines give this storage VM: a
    // store is loaded. One with no store (-EILSEQ: no ak-volumes
    // blobstore; a drive that failed to read is never formatted) gets a
    // new one only when the drive itself says it holds no data (task 6d),
    // or with format_blank; any other is held, left as it is and listed
    // in unassigned_drives().
    for (const auto& drive : config.found_drives) {
        auto r = await<StoreResult>(
            run, [&drive](auto finish) { VolumeStore::load(drive, std::move(finish)); });
        if (!r && r.error() == -EILSEQ) {
            const Erased e = config.format_blank ? Erased{.erased = true, .why = "ak.format_blank"}
                                                 : drive_erased(run, drive);
            if (!e.erased) {
                unassigned.push_back(std::format("{} (no volume store; {})", drive, e.why));
                continue;
            }
            r = await<StoreResult>(run, [&drive](auto finish) {
                VolumeStore::init(drive, default_cluster_bytes, std::move(finish));
            });
            if (!r) {
                unload_all();
                return std::unexpected(
                    std::format("drive {}: format failed ({})", drive, r.error()));
            }
            formatted.push_back(std::format("{} ({})", drive, e.why));
        }
        if (!r) {
            unassigned.push_back(std::format("{} (store unreadable: {})", drive, r.error()));
            continue;
        }
        stores.push_back(std::move(*r));
    }
    for (const auto& drive : config.format_drives) {
        auto r = await<StoreResult>(run, [&drive](auto finish) {
            VolumeStore::init(drive, default_cluster_bytes, std::move(finish));
        });
        if (!r) {
            unload_all();
            return std::unexpected(std::format("drive {}: format failed ({})", drive, r.error()));
        }
        stores.push_back(std::move(*r));
    }

    std::unique_ptr<StorageVmService> s{new StorageVmService()};
    s->_config = std::move(config);
    s->_unassigned = std::move(unassigned);
    s->_formatted = std::move(formatted);
    s->_store_count = stores.size();
    s->_worker = BackendWorker::create();
    s->_endpoints = StorageVmEndpoints::create(s->_config.endpoints);
    if (!s->_worker || !s->_endpoints) {
        unload_all();
        return std::unexpected(std::string{"backend worker or endpoints"});
    }
    std::optional<tls::Config> storage_tls;
    if (s->_config.identity != nullptr) {
        storage_tls = s->_config.identity->config(tls::Role::client);
    }
    s->_role = StorageRole::create({.functions = s->_config.functions,
                                    .function_dir = {},
                                    .endpoints = s->_endpoints.get(),
                                    .server_id = s->_config.server_id,
                                    .verify_config = s->_config.verify_config,
                                    .storage_tls = std::move(storage_tls),
                                    .initiator = {},
                                    .khold_initiator = {},
                                    .images = s->_config.images,
                                    .targets = s->_config.targets,
                                    .target_address = s->_config.target_address,
                                    .target_address6 = s->_config.target_address6},
                                   std::move(stores), *s->_worker, run);
    if (!s->_role) {
        return std::unexpected(std::string{"storage role"});
    }
    if (s->_config.identity != nullptr) {
        StorageRole* role = s->_role.get();
        s->_enrollment.emplace(*s->_config.identity, helm::oar::Role::blk, tls::Role::client,
                               [role](const tls::Config& cfg) {
                                   role->set_storage_tls(cfg);
                                   return true;
                               });
        role->set_enrollment(*s->_enrollment);
    }
    return s;
}

StorageVmService::~StorageVmService() {
    // Functions cleaned and stores unloaded on the app thread, before the
    // endpoints go (the controllers are gone by then) and the worker.
    _role.reset();
    _endpoints.reset();
    _worker.reset();
}

namespace {

// One connection from hull: the stream and the binding OarLink runs on.
struct Sideband {
    std::unique_ptr<helm::VsockLink> link;  // ether only: the binding points at it
    std::unique_ptr<helm::Binding> binding;
    const helm::VsockLink* stream{nullptr};
};

auto open_sideband(int fd, std::optional<std::uint8_t> ether) -> std::optional<Sideband> {
    namespace sf = helm::sideband_frame;
    auto link =
        helm::VsockLink::adopt(fd, ether ? sf::max_frame_size : helm::mctp::max_packet_size);
    if (!link) {
        return std::nullopt;
    }
    Sideband s;
    if (!ether) {
        auto b = std::make_unique<helm::VsockBinding>(std::move(*link));
        s.stream = &b->link();
        s.binding = std::move(b);
        return s;
    }
    const auto key = helm::make_sideband_key();
    if (!key) {
        return std::nullopt;
    }
    s.link = std::move(*link);
    s.stream = s.link.get();
    s.binding = std::make_unique<helm::EthernetSidebandBinding>(
        *s.link, sf::Role::data, *ether, *key, [](const sf::PublicKey&) { return true; });
    return s;
}

}  // namespace

auto StorageVmService::serve(int listen_fd, const std::atomic<bool>& stop,
                             const std::function<void()>& tick) -> void {
    std::optional<Sideband> sideband;
    std::unique_ptr<helm::OarEndpoint> endpoint;
    auto last_tick = std::chrono::steady_clock::now();
    while (!stop.load()) {
        pollfd p{
            .fd = sideband ? sideband->stream->fd() : listen_fd, .events = POLLIN, .revents = 0};
        if (sideband && sideband->stream->unsent() > 0) {
            p.events = static_cast<short>(p.events | POLLOUT);
        }
        if (::poll(&p, 1, 200) < 0 && errno != EINTR) {
            return;
        }
        if (const auto now = std::chrono::steady_clock::now(); now - last_tick >= 1s) {
            last_tick = now;
            if (tick) {
                tick();
            }
        }
        if (!sideband) {
            if ((p.revents & POLLIN) == 0) {
                continue;
            }
            const int fd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (fd < 0) {
                continue;
            }
            sideband = open_sideband(fd, _config.ether_sideband);
            if (!sideband) {
                continue;
            }
            endpoint = std::make_unique<helm::OarEndpoint>(*sideband->binding, _config.link);
            ++_connections;
            continue;
        }
        // Drain what arrived; each call takes one packet. On the Ethernet
        // sideband a call also answers helm's hellos.
        for (;;) {
            auto r = endpoint->serve_one(*_role, 0ms);
            if (r) {
                continue;
            }
            if (r.error() != helm::BindingError::timed_out || sideband->stream->closed()) {
                // helm went (restart, failover to a standby), or hull
                // dropped the stream: wait for the next connection, as a
                // board does.
                endpoint.reset();
                sideband.reset();
            }
            break;
        }
    }
}

}  // namespace ak::oar::blk::spdk
