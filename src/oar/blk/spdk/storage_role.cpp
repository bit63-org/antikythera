// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/storage_role.hpp"

#include <algorithm>
#include <cerrno>
#include <format>
#include <future>
#include <optional>
#include <system_error>
#include <thread>
#include <utility>

#include <spdk/thread.h>

#include "oar/blk/file_backend.hpp"
#include "oar/blk/xts_cipher.hpp"

namespace ak::oar::blk::spdk {

namespace {

namespace oar = helm::oar;
using oar::Status;

// One step whose `finish(T)` ends it; the caller gets T.
template<typename T>
auto call(const SpdkRun& run, std::move_only_function<void(std::move_only_function<void(T)>)> start)
    -> T {
    std::optional<T> out;
    run([&out, &start](std::move_only_function<void()> done) mutable {
        start([&out, d = std::move(done)](T v) mutable {
            out = std::move(v);
            d();
        });
    });
    return std::move(*out);
}

// Calls `ready` from a poller until it is true, then `done`.
auto when(std::move_only_function<bool()> ready, std::move_only_function<void()> done) -> void {
    struct Ctx {
        std::move_only_function<bool()> ready;
        std::move_only_function<void()> done;
        spdk_poller* poller{nullptr};
    };
    if (ready()) {
        done();
        return;
    }
    auto* ctx = new Ctx{.ready = std::move(ready), .done = std::move(done)};
    ctx->poller = spdk_poller_register(
        [](void* arg) -> int {
            auto* c = static_cast<Ctx*>(arg);
            if (!c->ready()) {
                return SPDK_POLLER_IDLE;
            }
            spdk_poller_unregister(&c->poller);
            auto d = std::move(c->done);
            delete c;
            d();
            return SPDK_POLLER_BUSY;
        },
        ctx, 0);
}

}  // namespace

auto run_on(spdk_thread* thread) -> SpdkRun {
    return [thread](SpdkStep step) {
        struct Msg {
            SpdkStep step;
            std::promise<void> finished;
        };
        Msg m{.step = std::move(step), .finished = {}};
        auto fut = m.finished.get_future();
        while (spdk_thread_send_msg(
                   thread,
                   [](void* arg) {
                       auto* msg = static_cast<Msg*>(arg);
                       msg->step([msg] { msg->finished.set_value(); });
                   },
                   &m) == -ENOMEM) {
            std::this_thread::yield();
        }
        fut.wait();
    };
}

auto volume_id_text(std::uint64_t volume_id) -> std::string {
    return std::format("vol-{:017x}", volume_id);
}

auto function_listener(const StorageRoleConfig& config, std::uint16_t fn) -> std::filesystem::path {
    return config.function_dir / std::format("fn-{}", fn);
}

auto StorageRole::create(StorageRoleConfig config, std::vector<std::unique_ptr<VolumeStore>> stores,
                         BackendWorker& worker, SpdkRun run) -> std::unique_ptr<StorageRole> {
    if (config.functions == 0 || config.functions > max_storage_functions ||
        (config.endpoints == nullptr && config.function_dir.empty()) || !run) {
        return nullptr;
    }
    for (std::uint16_t f = 0; config.endpoints == nullptr && f < config.functions; ++f) {
        std::error_code ec;
        std::filesystem::create_directories(function_listener(config, f), ec);
        if (ec) {
            return nullptr;
        }
    }
    return std::unique_ptr<StorageRole>{
        new StorageRole{std::move(config), std::move(stores), worker, std::move(run)}};
}

StorageRole::StorageRole(StorageRoleConfig config, std::vector<std::unique_ptr<VolumeStore>> stores,
                         BackendWorker& worker, SpdkRun run)
    : _config{std::move(config)},
      _stores{std::move(stores)},
      _worker{worker},
      _run{std::move(run)} {}

StorageRole::~StorageRole() {
    _run([this](std::move_only_function<void()> done) {
        // Close the functions one by one, then unload the stores.
        struct Teardown {
            StorageRole* self;
            std::move_only_function<void()> done;
            static auto next(std::shared_ptr<Teardown> t) -> void {
                if (!t->self->_functions.empty()) {
                    const auto fn = t->self->_functions.begin()->first;
                    t->self->close(fn, [t] { next(t); });
                    return;
                }
                if (!t->self->_stores.empty()) {
                    auto store = std::move(t->self->_stores.back());
                    t->self->_stores.pop_back();
                    VolumeStore::unload(std::move(store), [t](int) { next(t); });
                    return;
                }
                auto d = std::move(t->done);
                d();
            }
        };
        Teardown::next(std::make_shared<Teardown>(Teardown{.self = this, .done = std::move(done)}));
    });
}

auto StorageRole::store_of(helm::VolumeId volume) -> VolumeStore* {
    for (auto& s : _stores) {
        if (std::ranges::contains(s->volumes(), volume)) {
            return s.get();
        }
    }
    return nullptr;
}

auto StorageRole::attached(helm::VolumeId volume) const -> bool {
    return std::ranges::any_of(_functions,
                               [volume](const auto& f) { return f.second.volume == volume; });
}

auto StorageRole::close(std::uint16_t fn, std::move_only_function<void()> done) -> void {
    auto node = _functions.extract(fn);
    if (node.empty()) {
        done();
        return;
    }
    auto f = std::move(node.mapped());
    // The controller first (the guest's queues go), then the AK bdev (its
    // engine wipes the key and destroys the backend on the worker), then
    // wait for that close to reach the store, so the volume can be opened
    // or erased at once.
    auto after = [this, fn, name = std::move(f.bdev), volume = f.volume,
                  d = std::move(done)]() mutable {
        if (_config.endpoints != nullptr) {
            _config.endpoints->release(fn);
        }
        AkBdev::destroy(name, [this, volume, d2 = std::move(d)](int) mutable {
            when(
                [this, volume] {
                    auto* s = store_of(volume);
                    return s == nullptr || !s->is_open(volume);
                },
                std::move(d2));
        });
    };
    if (f.virtio) {
        VirtioController::destroy(std::move(f.virtio), std::move(after));
    } else {
        VolumeController::destroy(std::move(f.controller), std::move(after));
    }
}

auto StorageRole::function_inventory() -> std::expected<oar::Inventory, oar::Status> {
    oar::Inventory inv{.role = oar::Role::blk, .vtep = {}, .functions = {}};
    for (std::uint16_t f = 0; f < _config.functions; ++f) {
        inv.functions.push_back({.fn = f, .type = helm::FunctionType::blk_fn});
    }
    return inv;
}

auto StorageRole::prepare_function(const oar::PrepareFunction& request) -> oar::Status {
    if (request.fn >= _config.functions) {
        return Status::unknown_function;
    }
    const auto* cfg = std::get_if<oar::BlkConfig>(&request.config);
    if (request.type != helm::FunctionType::blk_fn || cfg == nullptr) {
        return Status::wrong_type;
    }
    // NVMe, or virtio-blk with endpoints (see the header); network
    // volumes are task 11's.
    const auto interface = cfg->guest_interface();
    const bool virtio = interface == proto::GuestBlockInterface::virtio_blk;
    if ((interface != proto::GuestBlockInterface::nvme && !virtio) || cfg->network() ||
        (virtio && _config.endpoints == nullptr)) {
        return Status::unsupported;
    }
    const auto fn = request.fn;
    const auto vm = request.vm_id;
    const auto volume = cfg->volume_id;
    StorageVmEndpoints::Listen listen;
    VirtioParams virtio_params;
    if (virtio) {
        virtio_params = _config.endpoints->virtio_listen(fn);
    } else if (_config.endpoints != nullptr) {
        listen = _config.endpoints->listen(fn);
    } else {
        listen.trid = "trtype:VFIOUSER traddr:" + function_listener(_config, fn).native();
    }
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        if (_functions.contains(fn) || attached(volume)) {
            finish(Status::busy);
            return;
        }
        auto* store = store_of(volume);
        if (store == nullptr) {
            finish(Status::failed);
            return;
        }
        store->open(volume, [this, fn, vm, volume, virtio, listen = std::move(listen),
                             virtio_params = std::move(virtio_params),
                             finish = std::move(finish)](auto opened) mutable {
            if (!opened) {
                finish(opened.error().kind == LvolFailure::Kind::busy ? Status::busy
                                                                      : Status::failed);
                return;
            }
            const VolumeMetadata m = (*opened)->metadata();
            if (m.owner_vm != vm || m.logical_block_size == 0) {
                // Another VM's volume. Answer once the store has closed
                // it, so the owner's prepare that may follow finds it free.
                opened->reset();
                when(
                    [this, volume] {
                        auto* s = store_of(volume);
                        return s == nullptr || !s->is_open(volume);
                    },
                    [f = std::move(finish)]() mutable { f(Status::failed); });
                return;
            }
            const std::string name = "ak-" + volume_id_text(volume);
            auto ak = AkBdev::create(
                {.name = name,
                 .volume = {.block_size = m.logical_block_size,
                            .num_blocks = m.capacity_sectors * sector_size / m.logical_block_size,
                            .trim = true}},
                std::move(*opened), _worker);
            if (!ak) {
                finish(Status::failed);
                return;
            }
            if (virtio) {
                virtio_params.bdev_name = name;
                auto v = VirtioController::create(virtio_params);
                if (!v) {
                    AkBdev::destroy(name,
                                    [f = std::move(finish)](int) mutable { f(Status::failed); });
                    return;
                }
                _functions.emplace(fn, Function{.vm = vm,
                                                .volume = volume,
                                                .bdev = name,
                                                .ak = *ak,
                                                .controller = nullptr,
                                                .virtio = std::move(*v)});
                finish(Status::ok);
                return;
            }
            VolumeController::create(
                {.volume_id = volume_id_text(volume),
                 .bdev_name = name,
                 .listen = std::move(listen.trid),
                 .listen_options = std::move(listen.options)},
                [this, fn, vm, volume, name, ak = *ak,
                 finish = std::move(finish)](VolumeController::Created c) mutable {
                    if (!c) {
                        AkBdev::destroy(
                            name, [f = std::move(finish)](int) mutable { f(Status::failed); });
                        return;
                    }
                    _functions.emplace(fn, Function{.vm = vm,
                                                    .volume = volume,
                                                    .bdev = name,
                                                    .ak = ak,
                                                    .controller = std::move(*c),
                                                    .virtio = nullptr});
                    finish(Status::ok);
                });
        });
    });
}

auto StorageRole::clean_function(const oar::CleanFunction& request) -> oar::Status {
    if (request.fn >= _config.functions) {
        return Status::unknown_function;
    }
    if (request.action != helm::CleaningAction::drop_volume_key) {
        return Status::wrong_type;
    }
    const auto fn = request.fn;
    return call<Status>(_run, [this, fn](std::move_only_function<void(Status)> finish) {
        close(fn, [f = std::move(finish)]() mutable { f(Status::ok); });
    });
}

auto StorageRole::deliver_key(const oar::DeliverKey& request) -> oar::Status {
    if (request.fn >= _config.functions) {
        return Status::unknown_function;
    }
    if (request.image_key) {
        return Status::failed;  // no image volumes here (task 10)
    }
    // The key is copied into the engine's slot during the step, while the
    // caller's message still holds it.
    const auto fn = request.fn;
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        const auto it = _functions.find(fn);
        if (it == _functions.end() || it->second.volume != request.volume_id) {
            finish(Status::busy);
            return;
        }
        auto ok = it->second.ak->engine().deliver_key(request.key);
        finish(ok ? Status::ok
                  : (ok.error() == KeyError::occupied ? Status::busy : Status::failed));
    });
}

auto StorageRole::drop_key(const oar::DropKey& request) -> oar::Status {
    if (request.fn >= _config.functions) {
        return Status::unknown_function;
    }
    const auto fn = request.fn;
    const auto volume = request.volume_id;
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        const auto it = _functions.find(fn);
        if (it == _functions.end() || it->second.volume != volume) {
            finish(Status::busy);
            return;
        }
        it->second.ak->engine().drop_key();
        finish(Status::ok);
    });
}

auto StorageRole::map_update(std::span<const std::byte> /*frame*/) -> oar::Status {
    return Status::unsupported;  // a blk role keeps no map
}

auto StorageRole::health() -> std::expected<oar::Health, oar::Status> {
    return oar::Health{.state = oar::HealthState::ok, .fault_code = 0, .uptime_seconds = 0};
}

auto StorageRole::create_volume(const oar::CreateVolume& request) -> oar::Status {
    if (request.image_store != 0) {
        return Status::unsupported;  // image volumes: task 10
    }
    const VolumeMetadata m{.volume_id = request.volume_id,
                           .owner_vm = request.owner_vm,
                           .capacity_sectors = request.capacity_sectors,
                           .logical_block_size = request.block_size,
                           .wrapped_key = {request.wrapped_key.begin(), request.wrapped_key.end()},
                           .image = std::nullopt};
    return call<Status>(_run, [this, &m](std::move_only_function<void(Status)> finish) {
        if (store_of(m.volume_id) != nullptr) {
            finish(Status::failed);  // never overwrite
            return;
        }
        // Thin volumes: the drive with the most free space.
        VolumeStore* best = nullptr;
        for (auto& s : _stores) {
            if (best == nullptr || s->free_bytes() > best->free_bytes()) {
                best = s.get();
            }
        }
        if (best == nullptr) {
            finish(Status::failed);
            return;
        }
        // create() opens the new volume; closing it is dropping the backend.
        best->create(m, [best, id = m.volume_id, f = std::move(finish)](auto made) mutable {
            if (!made) {
                f(Status::failed);
                return;
            }
            made->reset();
            when([best, id] { return !best->is_open(id); },
                 [f2 = std::move(f)]() mutable { f2(Status::ok); });
        });
    });
}

auto StorageRole::delete_volume(const oar::DeleteVolume& request) -> oar::Status {
    const auto volume = request.volume_id;
    return call<Status>(_run, [this, volume](std::move_only_function<void(Status)> finish) {
        // helm crypto-erased its copy of the key first; a function still
        // holding the volume (its VM destroyed, the function not yet
        // cleaned) lets go now.
        std::optional<std::uint16_t> holder;
        for (const auto& [fn, f] : _functions) {
            if (f.volume == volume) {
                holder = fn;
            }
        }
        auto erase = [this, volume, f = std::move(finish)]() mutable {
            auto* store = store_of(volume);
            if (store == nullptr) {
                f(Status::failed);
                return;
            }
            store->erase(volume, [f2 = std::move(f)](auto erased) mutable {
                f2(erased ? Status::ok : Status::failed);
            });
        };
        if (holder) {
            close(*holder, std::move(erase));
        } else {
            erase();
        }
    });
}

auto StorageRole::volumes() -> std::vector<std::uint64_t> {
    return call<std::vector<std::uint64_t>>(
        _run, [this](std::move_only_function<void(std::vector<std::uint64_t>)> finish) {
            std::vector<std::uint64_t> out;
            for (const auto& s : _stores) {
                const auto v = s->volumes();
                out.insert(out.end(), v.begin(), v.end());
            }
            std::ranges::sort(out);
            finish(std::move(out));
        });
}

}  // namespace ak::oar::blk::spdk
