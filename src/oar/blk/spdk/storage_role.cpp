// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/storage_role.hpp"

#include <algorithm>
#include <cerrno>
#include <format>
#include <future>
#include <limits>
#include <optional>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

#include <openssl/evp.h>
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

// Image stores a newer helm table replaced that the role keeps (their
// open volumes may still use them): a table that would pass this is
// refused as busy until the storage VM restarts.
constexpr std::size_t max_retired_stores = 64;

// SHA-256 over a store's text and certificates, each length-prefixed, so
// the role can tell an unchanged store without keeping its secret key.
auto store_digest(std::string_view text, std::string_view ca, std::array<std::byte, 32>& out)
    -> bool {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        return false;
    }
    const auto add = [ctx](std::string_view part) {
        const auto n = static_cast<std::uint64_t>(part.size());
        return EVP_DigestUpdate(ctx, &n, sizeof n) == 1 &&
               EVP_DigestUpdate(ctx, part.data(), part.size()) == 1;
    };
    unsigned int len = 0;
    const bool ok =
        EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 && add(text) && add(ca) &&
        EVP_DigestFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()), &len) == 1 &&
        len == out.size();
    EVP_MD_CTX_free(ctx);
    return ok;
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

namespace {

auto wipe(std::string& s) noexcept -> void {
    volatile char* p = s.data();
    for (std::size_t i = 0; i < s.size(); ++i) {
        p[i] = 0;
    }
    s.clear();
}

}  // namespace

auto StorageRole::wipe_access(Exposure& where) noexcept -> void {
    if (where.host) {
        wipe(where.host->secret);
        wipe(where.host->ctrlr_secret);
        where.host.reset();
    }
    if (where.initiator) {
        wipe(where.initiator->chap_secret);
        wipe(where.initiator->mutual_secret);
        where.initiator.reset();
    }
}

auto volume_id_text(std::uint64_t volume_id) -> std::string {
    return proto::storage_volume_id_text(volume_id);
}

auto function_listener(const StorageRoleConfig& config, std::uint16_t fn) -> std::filesystem::path {
    return config.function_dir / std::format("fn-{}", fn);
}

auto StorageRole::create(StorageRoleConfig config, std::vector<std::unique_ptr<VolumeStore>> stores,
                         BackendWorker& worker, SpdkRun run) -> std::unique_ptr<StorageRole> {
    if (config.functions == 0 || config.functions > max_storage_functions ||
        config.targets > max_storage_targets ||
        (config.targets != 0 && config.target_address.empty()) ||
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
      _run{std::move(run)},
      _network{_config.server_id, _config.verify_config},
      _reports{_config.server_id},
      _started_stores{_config.images.stores} {}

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
                // The portal's listener last, on this thread.
                t->self->_portal.reset();
                auto d = std::move(t->done);
                d();
            }
        };
        Teardown::next(std::make_shared<Teardown>(Teardown{.self = this, .done = std::move(done)}));
    });
}

auto StorageRole::serves(std::uint16_t fn) const noexcept -> bool {
    return oar::is_target_function(fn) ? oar::target_index(fn) < _config.targets
                                       : fn < _config.functions;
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
    // A target's secrets go with it.
    wipe_access(f.where);
    auto after = [this, fn, name = std::move(f.bdev), volume = f.volume,
                  d = std::move(done)]() mutable {
        if (_config.endpoints != nullptr && !oar::is_target_function(fn)) {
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
    } else if (f.iscsi) {
        IscsiTarget::destroy(std::move(f.iscsi), std::move(after));
    } else if (f.controller) {
        VolumeController::destroy(std::move(f.controller), std::move(after));
    } else {
        after();  // never keyed: no controller was brought up
    }
}

auto StorageRole::function_inventory() -> std::expected<oar::Inventory, oar::Status> {
    oar::Inventory inv{.role = oar::Role::blk, .vtep = {}, .functions = {}};
    for (std::uint16_t f = 0; f < _config.functions; ++f) {
        inv.functions.push_back({.fn = f, .type = helm::FunctionType::blk_fn});
    }
    // Target functions follow (their numbers are all higher), so helm's
    // pool tracks, assigns and cleans them as it does any blk function.
    // No device stands behind one: the controller never plugs it.
    for (std::uint16_t t = 0; t < _config.targets; ++t) {
        inv.functions.push_back(
            {.fn = static_cast<oar::FunctionNumber>(oar::target_function_bit | t),
             .type = helm::FunctionType::blk_fn});
    }
    return inv;
}

auto StorageRole::expose(std::uint16_t fn, Function f, const AkBdevParams& params,
                         std::unique_ptr<BlockBackend> backend, Exposure where,
                         BackendWorker& worker, std::move_only_function<void(Status)> finish)
    -> void {
    auto ak = AkBdev::create(params, std::move(backend), worker);
    if (!ak) {
        finish(Status::failed);
        return;
    }
    f.bdev = params.name;
    f.ak = *ak;
    f.shown = f.volume;
    f.where = std::move(where);
    _functions.emplace(fn, std::move(f));
    finish(Status::ok);
}

auto StorageRole::bring_up(std::uint16_t fn, std::move_only_function<void(Status)> finish) -> void {
    const auto it = _functions.find(fn);
    if (it == _functions.end()) {
        finish(Status::busy);
        return;
    }
    Function& f = it->second;
    if (f.controller || f.virtio || f.iscsi) {
        finish(Status::ok);
        return;
    }
    if (f.where.target == proto::GuestBlockInterface::iscsi) {
        finish(bring_up_iscsi(fn, f));
        return;
    }
    if (f.where.target && !f.where.host) {
        finish(Status::failed);  // no target_access yet: nobody may log in
        return;
    }
    if (f.where.virtio) {
        auto params = f.where.virtio_params;
        params.bdev_name = f.bdev;
        auto v = VirtioController::create(params);
        if (!v) {
            finish(Status::failed);
            return;
        }
        f.virtio = std::move(*v);
        finish(Status::ok);
        return;
    }
    VolumeController::create(
        {.volume_id = volume_id_text(f.shown),
         .bdev_name = f.bdev,
         .listen = f.where.listen.trid,
         .also_listen = f.where.also_listen,
         .host = f.where.host,
         .listen_options = f.where.listen.options},
        [this, fn, finish = std::move(finish)](VolumeController::Created c) mutable {
            const auto at = _functions.find(fn);
            if (!c || at == _functions.end()) {
                finish(Status::failed);
                return;
            }
            at->second.controller = std::move(*c);
            finish(Status::ok);
        });
}

auto StorageRole::bring_up_iscsi(std::uint16_t fn, Function& f) -> Status {
    if (!f.where.initiator) {
        return Status::failed;  // no target_access yet
    }
    if (!_portal) {
        std::vector<std::string> more;
        if (!_config.target_address6.empty()) {
            more.push_back(std::format("[{}]", _config.target_address6));
        }
        auto p = IscsiPortal::create({.tag = 1,
                                      .host = _config.target_address,
                                      .port = _config.iscsi_port,
                                      .more_hosts = std::move(more)});
        if (!p) {
            return Status::failed;
        }
        _portal = std::move(*p);
    }
    auto t = IscsiTarget::create({.volume_id = volume_id_text(f.shown),
                                  .bdev_name = f.bdev,
                                  .portal_tag = _portal->tag(),
                                  .tag = static_cast<int>(oar::target_index(fn)) + 1,
                                  .initiator = *f.where.initiator});
    if (!t) {
        return Status::failed;
    }
    f.iscsi = std::move(*t);
    return Status::ok;
}

auto StorageRole::prepare_function(const oar::PrepareFunction& request) -> oar::Status {
    if (!serves(request.fn)) {
        return Status::unknown_function;
    }
    const auto* cfg = std::get_if<oar::BlkConfig>(&request.config);
    if (request.type != helm::FunctionType::blk_fn || cfg == nullptr) {
        return Status::wrong_type;
    }
    // NVMe, or virtio-blk with endpoints, on an emulated function; NVMe/TCP
    // or iSCSI on a target function (see the header).
    const auto interface = cfg->guest_interface();
    const bool virtio = interface == proto::GuestBlockInterface::virtio_blk;
    const bool target = oar::is_target_function(request.fn);
    const bool network_interface = interface == proto::GuestBlockInterface::nvme_tcp ||
                                   interface == proto::GuestBlockInterface::iscsi;
    if (target != network_interface ||
        (!target && interface != proto::GuestBlockInterface::nvme && !virtio) ||
        (virtio && _config.endpoints == nullptr)) {
        return Status::unsupported;
    }
    const auto fn = request.fn;
    const auto vm = request.vm_id;
    const auto volume = cfg->volume_id;
    Exposure where{.virtio = virtio, .listen = {}, .virtio_params = {}};
    if (target) {
        where.target = interface;
        if (interface == proto::GuestBlockInterface::nvme_tcp) {
            where.listen.trid = std::format("trtype:TCP adrfam:IPv4 traddr:{} trsvcid:{}",
                                            _config.target_address, _config.nvme_tcp_port);
            if (!_config.target_address6.empty()) {
                where.also_listen = std::format("trtype:TCP adrfam:IPv6 traddr:{} trsvcid:{}",
                                                _config.target_address6, _config.nvme_tcp_port);
            }
        }
    } else if (virtio) {
        where.virtio_params = _config.endpoints->virtio_listen(fn);
    } else if (_config.endpoints != nullptr) {
        where.listen = _config.endpoints->listen(fn);
    } else {
        where.listen.trid = "trtype:VFIOUSER traddr:" + function_listener(_config, fn).native();
    }
    if (cfg->network()) {
        return prepare_network(fn, request, *cfg, std::move(where));
    }
    // An image volume comes back open, to be built on this thread.
    std::unique_ptr<LvolBackend> image_volume;
    VolumeMetadata image_header{};
    const Status status = call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        if (_functions.contains(fn) || attached(volume)) {
            finish(Status::busy);
            return;
        }
        auto* store = store_of(volume);
        if (store == nullptr) {
            finish(Status::failed);
            return;
        }
        // The caller waits for `finish`, so its locals outlive the open.
        store->open(volume, [this, fn, vm, volume, &where, &image_header, &image_volume,
                             finish = std::move(finish)](auto opened) mutable {
            if (!opened) {
                finish(opened.error().kind == LvolFailure::Kind::busy ? Status::busy
                                                                      : Status::failed);
                return;
            }
            const VolumeMetadata m = (*opened)->metadata();
            if (m.owner_vm != vm || m.logical_block_size == 0 ||
                (m.image && _config.images.cache == nullptr)) {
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
            if (m.image) {
                image_header = m;
                image_volume = std::move(*opened);
                finish(Status::ok);
                return;
            }
            const AkBdevParams params{
                .name = "ak-" + volume_id_text(volume),
                .volume = {.block_size = m.logical_block_size,
                           .num_blocks = m.capacity_sectors * sector_size / m.logical_block_size,
                           .trim = true},
                .uuid = {},
                .read_only = false};
            Function f{.vm = vm,
                       .volume = volume,
                       .bdev = {},
                       .ak = nullptr,
                       .controller = nullptr,
                       .virtio = nullptr,
                       .network = nullptr,
                       .hold = nullptr,
                       .khold = nullptr,
                       .attachment_id = 0,
                       .generation = 0};
            expose(fn, std::move(f), params, std::move(*opened), std::move(where), _worker,
                   std::move(finish));
        });
    });
    if (status != Status::ok || !image_volume) {
        return status;
    }
    return prepare_image(fn, vm, image_header, std::move(image_volume), std::move(where));
}

auto StorageRole::image_worker(std::uint16_t fn) -> BackendWorker* {
    auto& w = _image_workers[fn];
    if (!w) {
        w = BackendWorker::create();
    }
    return w.get();
}

auto StorageRole::prepare_image(std::uint16_t fn, helm::VmId vm, const VolumeMetadata& m,
                                std::unique_ptr<LvolBackend> volume, Exposure where)
    -> oar::Status {
    // The manifest fetch, and the overlay's discard of what an earlier
    // attachment left, wait on the network and on the app thread: here,
    // on the sideband thread. Failing drops the volume, which closes it.
    BackendWorker* worker = image_worker(fn);
    if (worker == nullptr) {
        return Status::failed;
    }
    auto lazy =
        open_image_volume(_config.images, m, {}, backend_overlay_storage(std::move(volume)));
    if (!lazy) {
        return Status::failed;
    }
    LazyImageBackend* image = lazy->get();
    const auto id = m.volume_id;
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        // Image blocks are never freed, so the bdev offers no unmap.
        const AkBdevParams params{
            .name = "ak-" + volume_id_text(id),
            .volume = {.block_size = m.logical_block_size,
                       .num_blocks = m.capacity_sectors * sector_size / m.logical_block_size,
                       .trim = false},
            .uuid = {},
            .read_only = false};
        Function f{.vm = vm,
                   .volume = id,
                   .bdev = {},
                   .ak = nullptr,
                   .controller = nullptr,
                   .virtio = nullptr,
                   .network = nullptr,
                   .hold = nullptr,
                   .khold = nullptr,
                   .attachment_id = 0,
                   .generation = 0,
                   .image = image};
        expose(fn, std::move(f), params, std::move(*lazy), std::move(where), *worker,
               std::move(finish));
    });
}

auto StorageRole::keyed(std::uint16_t fn, helm::VolumeId volume) -> std::optional<Keyed> {
    return call<std::optional<Keyed>>(
        _run, [&](std::move_only_function<void(std::optional<Keyed>)> finish) {
            const auto it = _functions.find(fn);
            if (it == _functions.end() || it->second.volume != volume) {
                finish(std::nullopt);
                return;
            }
            finish(Keyed{.ak = it->second.ak, .image = it->second.image});
        });
}

auto StorageRole::prepare_network(std::uint16_t fn, const oar::PrepareFunction& request,
                                  const oar::BlkConfig& cfg, Exposure where) -> oar::Status {
    if (!_network.enabled()) {
        return Status::unsupported;
    }
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        if (_functions.contains(fn) || attached(cfg.volume_id)) {
            finish(Status::busy);
            return;
        }
        if (!_config.storage_tls) {
            finish(Status::failed);  // not enrolled yet: no certificate to present
            return;
        }
        // The owner check is the controller's here: it signed the config
        // listing this attachment, and helm unwraps the key for its VM.
        auto att = _network.open_attachment(cfg.volume_id, cfg.attachment_id, cfg.generation,
                                            *_config.storage_tls, _config.initiator,
                                            _config.khold_initiator);
        if (!att) {
            finish(att.error());
            return;
        }
        const AkBdevParams params{.name = "ak-" + volume_id_text(cfg.volume_id),
                                  // A hold volume's requests wait on the network like a khold
                                  // volume's; only khold frees space.
                                  .volume = {.block_size = att->block_size,
                                             .num_blocks = att->capacity_blocks,
                                             .trim = att->trim},
                                  .uuid = {},
                                  .read_only = att->read_only};
        // Every network attachment can become a mirror migration's source
        // (kythira khold task 19a).
        auto mirror = MirrorBackend::create(std::move(att->backend), att->trim);
        if (!mirror) {
            finish(Status::failed);
            return;
        }
        Function f{.vm = request.vm_id,
                   .volume = cfg.volume_id,
                   .bdev = {},
                   .ak = nullptr,
                   .controller = nullptr,
                   .virtio = nullptr,
                   .network = att->volume,
                   .hold = att->network,
                   .khold = att->khold,
                   .attachment_id = cfg.attachment_id,
                   .generation = cfg.generation,
                   .mirror = mirror.get()};
        expose(fn, std::move(f), params, std::move(mirror), std::move(where), _worker,
               [this, fn, finish = std::move(finish)](Status st) mutable {
                   // Attached mid-migration: the mirror starts now.
                   if (const auto it = _functions.find(fn);
                       st == Status::ok && it != _functions.end()) {
                       follow_mirror(it->second);
                   }
                   finish(st);
               });
    });
}

auto StorageRole::clean_function(const oar::CleanFunction& request) -> oar::Status {
    if (!serves(request.fn)) {
        return Status::unknown_function;
    }
    if (request.action != helm::CleaningAction::drop_volume_key) {
        return Status::wrong_type;
    }
    const auto fn = request.fn;
    drop_image_keys(fn);
    return call<Status>(_run, [this, fn](std::move_only_function<void(Status)> finish) {
        close(fn, [f = std::move(finish)]() mutable { f(Status::ok); });
    });
}

auto StorageRole::drop_image_keys(std::uint16_t fn) -> void {
    // An image volume's overlay is discarded with its keys, before the
    // engine closes (the discard waits for the app thread).
    const auto k = call<Keyed>(_run, [&](std::move_only_function<void(Keyed)> finish) {
        const auto it = _functions.find(fn);
        finish(it == _functions.end() ? Keyed{}
                                      : Keyed{.ak = it->second.ak, .image = it->second.image});
    });
    if (auto* image = k.image; image != nullptr) {
        static_cast<void>(
            k.ak->engine().with_backend([image](BlockBackend&) { image->drop_keys(); }));
    }
}

auto StorageRole::deliver_key(const oar::DeliverKey& request) -> oar::Status {
    if (!serves(request.fn)) {
        return Status::unknown_function;
    }
    const auto k = keyed(request.fn, request.volume_id);
    if (!k) {
        return Status::busy;
    }
    // Only an image volume takes an image key.
    if (request.image_key && k->image == nullptr) {
        return Status::failed;
    }
    // The engine copies the key into its slot now, while the caller's
    // message still holds it.
    auto& engine = k->ak->engine();
    if (auto ok = engine.deliver_key(request.key); !ok) {
        return ok.error() == KeyError::occupied ? Status::busy : Status::failed;
    }
    if (k->image == nullptr) {
        return keyed_up(request.fn, engine);
    }
    // An image volume's backend re-encrypts image blocks under the same
    // key, decrypting an encrypted image's under K_img first; both hold
    // the key or neither does, and the backend refuses a K_img for a
    // plain image and its absence for an encrypted one.
    std::optional<XtsKey> image_key;
    if (request.image_key) {
        image_key = *request.image_key;
    }
    bool loaded = false;
    auto* image = k->image;
    const bool ran = engine.with_backend(
        [&](BlockBackend&) { loaded = image->load_keys(request.key, image_key).has_value(); });
    if (!ran || !loaded) {
        engine.drop_key();
        static_cast<void>(engine.with_backend([image](BlockBackend&) { image->drop_keys(); }));
        return Status::failed;
    }
    const auto up = keyed_up(request.fn, engine);
    if (up != Status::ok) {
        static_cast<void>(engine.with_backend([image](BlockBackend&) { image->drop_keys(); }));
    }
    return up;
}

auto StorageRole::keyed_up(std::uint16_t fn, VolumeEngine& engine) -> oar::Status {
    // The key is in: the function's controller may serve (if it has none
    // yet, it comes up now). Without one the key goes again.
    const auto up = call<Status>(_run, [this, fn](std::move_only_function<void(Status)> finish) {
        bring_up(fn, std::move(finish));
    });
    if (up != Status::ok) {
        engine.drop_key();
    }
    return up;
}

auto StorageRole::drop_key(const oar::DropKey& request) -> oar::Status {
    if (!serves(request.fn)) {
        return Status::unknown_function;
    }
    const auto k = keyed(request.fn, request.volume_id);
    if (!k) {
        return Status::busy;
    }
    auto& engine = k->ak->engine();
    engine.drop_key();
    if (auto* image = k->image; image != nullptr) {
        // And the overlay with it.
        static_cast<void>(engine.with_backend([image](BlockBackend&) { image->drop_keys(); }));
    }
    return Status::ok;
}

auto StorageRole::target_access(const oar::TargetAccess& access) -> oar::Status {
    if (!serves(access.fn)) {
        return Status::unknown_function;
    }
    // Copied now: the request is wiped after this returns.
    std::optional<HostAccess> host;
    std::optional<IscsiInitiatorAccess> initiator;
    if (access.interface == proto::GuestBlockInterface::nvme_tcp) {
        host = HostAccess{.host_nqn = std::string{access.name},
                          .secret = std::string{access.secret},
                          .ctrlr_secret = std::string{access.peer_secret}};
    } else {
        initiator = IscsiInitiatorAccess{.initiator_name = std::string{access.name},
                                         .chap_user = std::string{access.user},
                                         .chap_secret = std::string{access.secret},
                                         .mutual_user = std::string{access.peer_user},
                                         .mutual_secret = std::string{access.peer_secret}};
    }
    const auto fn = access.fn;
    const auto interface = access.interface;
    const auto status = call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        const auto it = _functions.find(fn);
        if (it == _functions.end()) {
            finish(Status::failed);  // not prepared
            return;
        }
        Function& f = it->second;
        if (f.where.target != interface) {
            finish(Status::wrong_type);
            return;
        }
        if (f.controller || f.iscsi) {
            finish(Status::busy);  // up: who may log in is fixed
            return;
        }
        wipe_access(f.where);
        f.where.host = std::move(host);
        f.where.initiator = std::move(initiator);
        finish(Status::ok);
    });
    // What was not moved in (a refusal) is wiped here.
    Exposure left{};
    left.host = std::move(host);
    left.initiator = std::move(initiator);
    wipe_access(left);
    return status;
}

auto StorageRole::function_of(helm::VolumeId volume) -> Function* {
    for (auto& [fn, f] : _functions) {
        if (f.volume == volume) {
            return &f;
        }
    }
    return nullptr;
}

auto StorageRole::follow(helm::VolumeId volume, std::uint64_t blocks,
                         std::move_only_function<bool(Function&)> route) -> bool {
    Function* f = function_of(volume);
    if (f == nullptr || f->network == nullptr) {
        return true;  // nothing live to follow
    }
    // The route on the worker, which owns the backend; then the size, on
    // this thread, which owns the bdev. A fenced attachment keeps its size.
    bool routed = false;
    if (!f->ak->engine().with_backend([&](BlockBackend&) { routed = route(*f); }) || !routed) {
        return false;
    }
    bool fenced = false;
    static_cast<void>(
        f->ak->engine().with_backend([&](BlockBackend&) { fenced = f->network->fenced(); }));
    return fenced || f->ak->grow(blocks);
}

auto StorageRole::route_targets(helm::VolumeId volume, const std::function<bool(Function&)>& route)
    -> bool {
    for (auto& [fn, f] : _functions) {
        if (f.target_volume == nullptr || f.target.volume_id != volume) {
            continue;
        }
        bool routed = false;
        if (!f.ak->engine().with_backend([&](BlockBackend&) { routed = route(f); }) || !routed) {
            return false;
        }
    }
    return true;
}

auto StorageRole::follow_mirror(Function& f) -> void {
    if (f.mirror == nullptr || !_config.storage_tls) {
        return;
    }
    using B = proto::MirrorBackend;
    const MirrorEnd source{f.khold != nullptr ? B::khold : B::hold, f.volume};
    MirrorBackend* const mirror = f.mirror;
    VolumeEngine& engine = f.ak->engine();
    if (f.target.backend == B::none) {
        const auto want = _network.mirror_target(source, f.attachment_id, f.generation);
        if (!want) {
            return;
        }
        auto att = _network.open_end(*want, f.attachment_id, f.generation, *_config.storage_tls,
                                     _config.initiator, _config.khold_initiator);
        if (!att) {
            return;  // tried again with the next config or layout
        }
        // The worker owns the mirror and both its ends from here on; a
        // target it never took is destroyed here, unused.
        bool added = false;
        if (!engine.with_backend(
                [&](BlockBackend&) { added = mirror->add_target(std::move(att->backend)); }) ||
            !added) {
            return;
        }
        f.target = *want;
        f.target_volume = att->volume;
        f.target_hold = att->network;
        f.target_khold = att->khold;
        report_mirroring(f);
        return;
    }
    switch (_network.mirror_outcome(source, f.target, f.attachment_id, f.generation)) {
        case MirrorOutcome::mirroring:
            // Said again on every config or layout followed: the
            // controller keeps it in memory only, and a new leader, which
            // sends every layout again, must hear it before the copy.
            report_mirroring(f);
            return;
        case MirrorOutcome::cut_over:
            static_cast<void>(engine.with_backend([mirror](BlockBackend&) { mirror->cut_over(); }));
            f.volume = f.target.volume_id;
            f.network = f.target_volume;
            f.hold = f.target_hold;
            f.khold = f.target_khold;
            break;
        case MirrorOutcome::stop:
            static_cast<void>(
                engine.with_backend([mirror](BlockBackend&) { mirror->drop_target(); }));
            break;
    }
    f.target = {};
    f.target_volume = nullptr;
    f.target_hold = nullptr;
    f.target_khold = nullptr;
}

auto StorageRole::report_mirroring(const Function& f) -> void {
    _reports.queue(proto::AttachmentStatus{.attachment_id = f.attachment_id,
                                           .volume_id = f.target.volume_id,
                                           .generation = f.generation,
                                           .state = proto::AttachmentState::mirroring,
                                           .slot = 0,
                                           .in_flight = 0});
}

auto StorageRole::replica_config(std::span<const std::byte> frame) -> oar::Status {
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        auto c = _network.check_config(frame);
        if (!c) {
            finish(c.error());
            return;
        }
        const proto::ReplicaConfig& rc = *c;
        if (!follow(rc.volume_id, rc.capacity_blocks, [&rc](Function& f) {
                return f.hold != nullptr && f.hold->set_route(rc).has_value();
            })) {
            finish(Status::failed);
            return;
        }
        // So does a mirror migration's hold target.
        if (!route_targets(rc.volume_id, [&rc](Function& f) {
                return f.target_hold != nullptr && f.target_hold->set_route(rc).has_value();
            })) {
            finish(Status::failed);
            return;
        }
        _network.keep(std::move(*c));
        for (auto& [fn, f] : _functions) {
            follow_mirror(f);
        }
        finish(Status::ok);
    });
}

auto StorageRole::volume_layout(std::span<const std::byte> frame) -> oar::Status {
    return call<Status>(_run, [&](std::move_only_function<void(Status)> finish) {
        auto l = _network.check_layout(frame);
        if (!l) {
            finish(l.error());
            return;
        }
        const proto::VolumeLayout& vl = *l;
        if (!follow(vl.volume_id, vl.capacity_blocks, [&vl](Function& f) {
                return f.khold != nullptr && f.khold->set_layout(vl).has_value();
            })) {
            finish(Status::failed);
            return;
        }
        // A mirror migration's khold target follows its own layouts.
        if (!route_targets(vl.volume_id, [&vl](Function& f) {
                return f.target_khold != nullptr && f.target_khold->set_layout(vl).has_value();
            })) {
            finish(Status::failed);
            return;
        }
        _network.keep(std::move(*l));
        for (auto& [fn, f] : _functions) {
            follow_mirror(f);
        }
        finish(Status::ok);
    });
}

auto StorageRole::cert_request() -> std::expected<oar::CertAnswer, oar::Status> {
    if (_enrollment == nullptr) {
        return std::unexpected(Status::unsupported);
    }
    return _enrollment->answer();
}

auto StorageRole::role_certificate(std::span<const std::byte> chain) -> oar::Status {
    return _enrollment == nullptr ? Status::unsupported : _enrollment->install(chain);
}

auto StorageRole::set_storage_tls(const tls::Config& config) -> void {
    _run([this, &config](std::move_only_function<void()> done) {
        _config.storage_tls = config;
        for (auto& [fn, f] : _functions) {
            if (f.network != nullptr) {
                static_cast<void>(f.ak->engine().with_backend(
                    [&f, &config](BlockBackend&) { f.network->set_tls(config); }));
            }
            if (f.target_volume != nullptr) {
                static_cast<void>(f.ak->engine().with_backend(
                    [&f, &config](BlockBackend&) { f.target_volume->set_tls(config); }));
            }
        }
        done();
    });
}

auto StorageRole::hold_reports(const oar::ReportRequest& request)
    -> std::expected<oar::ReportChunk, oar::Status> {
    using Answer = std::expected<oar::ReportChunk, oar::Status>;
    return call<Answer>(_run, [&](std::move_only_function<void(Answer)> finish) {
        // The faults since the last read first, so this read carries them.
        for (auto& [fn, f] : _functions) {
            if (f.network == nullptr) {
                continue;
            }
            std::vector<FaultEvent> faults;
            std::vector<FaultEvent> target_faults;
            static_cast<void>(f.ak->engine().with_backend([&](BlockBackend&) {
                faults = f.network->take_faults();
                if (f.target_volume != nullptr) {
                    target_faults = f.target_volume->take_faults();
                }
            }));
            _reports.faults(f.attachment_id, f.volume, f.generation, faults);
            // A mirror target's under its own volume.
            _reports.faults(f.attachment_id, f.target.volume_id, f.generation, target_faults);
        }
        finish(_reports.serve(request));
    });
}

auto StorageRole::map_update(std::span<const std::byte> /*frame*/) -> oar::Status {
    return Status::unsupported;  // a blk role keeps no map
}

auto StorageRole::health() -> std::expected<oar::Health, oar::Status> {
    return oar::Health{.state = oar::HealthState::ok, .fault_code = 0, .uptime_seconds = 0};
}

auto StorageRole::image_stores(const oar::ImageStores& table) -> oar::Status {
    if (_config.images.cache == nullptr) {
        return Status::unsupported;
    }
    // Every store first: a table that fails anywhere changes nothing.
    std::map<std::uint16_t, HelmStore> next;
    for (const auto& e : table.stores) {
        std::array<std::byte, 32> digest{};
        if (!store_digest(e.text, e.ca_pem, digest)) {
            return Status::failed;
        }
        if (const auto kept = _helm_stores.find(e.id);
            kept != _helm_stores.end() && kept->second.digest == digest) {
            continue;  // unchanged: kept below, not made again
        }
        auto loaded = load_image_store_text(e.text, e.ca_pem);
        if (!loaded) {
            return Status::bad_request;
        }
        next.emplace(e.id, HelmStore{.loaded = std::move(*loaded), .digest = digest});
    }
    // A store the table changes or drops stays alive while the role
    // does (open volumes use it); bound how many.
    const auto replaced = [&](std::uint16_t id) {
        return next.contains(id) ||
               std::ranges::none_of(table.stores, [id](const auto& e) { return e.id == id; });
    };
    const auto retiring = static_cast<std::size_t>(
        std::ranges::count_if(_helm_stores, [&](const auto& kv) { return replaced(kv.first); }));
    if (_retired_stores.size() + retiring > max_retired_stores) {
        return Status::busy;
    }
    for (auto it = _helm_stores.begin(); it != _helm_stores.end();) {
        if (replaced(it->first)) {
            _retired_stores.push_back(std::move(it->second.loaded));
            it = _helm_stores.erase(it);
        } else {
            ++it;
        }
    }
    for (auto& [id, store] : next) {
        _helm_stores.insert_or_assign(id, std::move(store));
    }
    auto merged = _started_stores;
    for (const auto& [id, store] : _helm_stores) {
        merged.insert_or_assign(id, ImageStore{.store = store.loaded.store.get(),
                                               .fetcher = store.loaded.fetcher.get(),
                                               .prefix = store.loaded.prefix});
    }
    _config.images.stores = std::move(merged);
    return Status::ok;
}

auto StorageRole::create_volume(const oar::CreateVolume& request) -> oar::Status {
    VolumeMetadata m{.volume_id = request.volume_id,
                     .owner_vm = request.owner_vm,
                     .capacity_sectors = request.capacity_sectors,
                     .logical_block_size = request.block_size,
                     .wrapped_key = {request.wrapped_key.begin(), request.wrapped_key.end()},
                     .image = std::nullopt};
    if (request.image_store != 0) {
        // A store this role knows; whether the image is there is checked
        // when the volume is attached.
        if (_config.images.cache == nullptr ||
            request.image_store > std::numeric_limits<std::uint16_t>::max() ||
            !_config.images.stores.contains(static_cast<std::uint16_t>(request.image_store))) {
            return Status::unsupported;
        }
        m.image = ImageSource{.store_id = request.image_store, .name = request.image_name};
    }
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
