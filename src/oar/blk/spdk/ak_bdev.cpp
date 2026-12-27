// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/ak_bdev.hpp"

#include <cerrno>
#include <cstring>
#include <thread>
#include <utility>
#include <vector>

extern "C" {
#include <spdk/bdev_module.h>
#include <spdk/thread.h>
}

namespace ak::oar::blk::spdk {

namespace {

auto module_init() -> int {
    return 0;
}
auto module_fini() -> void {}
auto ctx_size() -> int {
    return 0;  // no per-request context: the request lives in the engine
}

// Filled in by assignment: the C structs grow members SPDK leaves zero.
auto make_module() -> spdk_bdev_module {
    spdk_bdev_module m{};
    m.module_init = module_init;
    m.module_fini = module_fini;
    m.name = module_name.data();
    m.get_ctx_size = ctx_size;
    return m;
}

spdk_bdev_module g_module = make_module();

// SPDK_BDEV_MODULE_REGISTER, spelled out: the macro's name pasting needs a
// C identifier and its constructor must sit at namespace scope.
[[gnu::constructor]] auto register_module() -> void {
    spdk_bdev_module_list_add(&g_module);
}

// Hands a finished request back to the thread that submitted it.
struct Completion {
    spdk_bdev_io* io;
    IoStatus status;
};

auto complete_on_thread(void* arg) -> void {
    auto* c = static_cast<Completion*>(arg);
    spdk_bdev_io_complete(c->io, c->status == IoStatus::ok ? SPDK_BDEV_IO_STATUS_SUCCESS
                                                           : SPDK_BDEV_IO_STATUS_FAILED);
    delete c;
}

auto post_completion(spdk_bdev_io* io, IoStatus status) -> void {
    spdk_thread* thread = spdk_bdev_io_get_thread(io);
    auto* c = new Completion{io, status};
    // -ENOMEM only while SPDK's message pool is empty: it refills as the
    // reactor runs, and the request must not be lost.
    while (spdk_thread_send_msg(thread, complete_on_thread, c) == -ENOMEM) {
        std::this_thread::yield();
    }
}

auto submit(VolumeEngine& engine, spdk_bdev_io* io, IoType type) -> void {
    std::vector<iovec> iov;
    if (type == IoType::read || type == IoType::write) {
        const auto& b = io->u.bdev;
        iov.assign(b.iovs, b.iovs + b.iovcnt);
    }
    engine.submit(IoRequest{.type = type,
                            .offset_blocks = io->u.bdev.offset_blocks,
                            .num_blocks = io->u.bdev.num_blocks,
                            .iov = std::move(iov),
                            .done = [io](IoStatus s) { post_completion(io, s); }});
}

}  // namespace

struct AkBdev::Impl {
    spdk_bdev bdev{};
    std::string name;
    std::string product = "AK oar-blk volume";
    spdk_thread* destruct_thread{nullptr};
    AkBdev* owner{nullptr};
    bool read_only{false};

    static auto destruct(void* ctx) -> int;
    static auto submit_request(spdk_io_channel* ch, spdk_bdev_io* io) -> void;
    static auto io_type_supported(void* ctx, spdk_bdev_io_type type) -> bool;
    static auto get_io_channel(void* ctx) -> spdk_io_channel*;
    static auto read_buffer(spdk_io_channel* ch, spdk_bdev_io* io, bool ok) -> void;
    static auto finish_destruct(void* ctx) -> void;
};

namespace {

auto make_fn_table() -> spdk_bdev_fn_table {
    spdk_bdev_fn_table t{};
    t.destruct = AkBdev::Impl::destruct;
    t.submit_request = AkBdev::Impl::submit_request;
    t.io_type_supported = AkBdev::Impl::io_type_supported;
    t.get_io_channel = AkBdev::Impl::get_io_channel;
    return t;
}

const spdk_bdev_fn_table g_fn_table = make_fn_table();

auto channel_create(void* /*io_device*/, void* /*ctx*/) -> int {
    return 0;
}
auto channel_destroy(void* /*io_device*/, void* /*ctx*/) -> void {}

}  // namespace

auto to_string(AkBdevError::Kind k) noexcept -> const char* {
    switch (k) {
        case AkBdevError::Kind::volume:
            return "volume";
        case AkBdevError::Kind::bad_name:
            return "bad_name";
        case AkBdevError::Kind::register_failed:
            return "register_failed";
    }
    return "unknown";
}

AkBdev::AkBdev() : _impl{std::make_unique<Impl>()} {
    _impl->owner = this;
}

AkBdev::~AkBdev() = default;

auto AkBdev::bdev() noexcept -> spdk_bdev* {
    return &_impl->bdev;
}

auto AkBdev::create(const AkBdevParams& params, std::unique_ptr<BlockBackend> backend,
                    BackendWorker& worker) -> std::expected<AkBdev*, AkBdevError> {
    if (params.name.empty() || params.name.size() > max_name_bytes ||
        params.name.find('\0') != std::string::npos) {
        return std::unexpected(AkBdevError{.kind = AkBdevError::Kind::bad_name});
    }
    auto engine = VolumeEngine::create(params.volume, std::move(backend), worker);
    if (!engine) {
        return std::unexpected(
            AkBdevError{.kind = AkBdevError::Kind::volume, .volume = engine.error()});
    }
    // A local class may use the private destructor; std::default_delete may not.
    struct Deleter {
        auto operator()(AkBdev* p) const noexcept -> void { delete p; }
    };
    std::unique_ptr<AkBdev, Deleter> self{new AkBdev};
    self->_engine = std::move(*engine);
    Impl& impl = *self->_impl;
    impl.name = params.name;
    impl.read_only = params.read_only;
    const VolumeParams& v = params.volume;
    spdk_bdev& b = impl.bdev;
    b.name = impl.name.data();
    b.product_name = impl.product.data();
    b.blocklen = v.block_size;
    b.blockcnt = v.num_blocks;
    b.max_rw_size = v.max_transfer_bytes / v.block_size;
    b.write_cache = 1;
    std::memcpy(b.uuid.u.raw, params.uuid.data(), params.uuid.size());
    b.ctxt = self.get();
    b.fn_table = &g_fn_table;
    b.module = &g_module;

    spdk_io_device_register(self.get(), channel_create, channel_destroy, 0, impl.name.c_str());
    if (const int rc = spdk_bdev_register(&b); rc != 0) {
        // Not registered: nothing in SPDK refers to it but the io_device,
        // and no channel was taken, so the engine closes here and now.
        spdk_io_device_unregister(self.get(), nullptr);
        return std::unexpected(AkBdevError{.kind = AkBdevError::Kind::register_failed, .rc = rc});
    }
    return self.release();
}

auto AkBdev::grow(std::uint64_t num_blocks) -> bool {
    if (num_blocks <= _impl->bdev.blockcnt) {
        return true;
    }
    // The engine first, so a request for the new blocks that the
    // notification lets through finds them in range.
    return _engine->grow(num_blocks) &&
           spdk_bdev_notify_blockcnt_change(&_impl->bdev, num_blocks) == 0;
}

auto AkBdev::find(std::string_view name) -> AkBdev* {
    const std::string n{name};
    spdk_bdev* b = spdk_bdev_get_by_name(n.c_str());
    if (b == nullptr || b->module != &g_module) {
        return nullptr;
    }
    return static_cast<AkBdev*>(b->ctxt);
}

auto AkBdev::destroy(std::string_view name, std::move_only_function<void(int)> done) -> void {
    const std::string n{name};
    auto* cb = new std::move_only_function<void(int)>(std::move(done));
    const int rc = spdk_bdev_unregister_by_name(
        n.c_str(), &g_module,
        [](void* arg, int err) {
            auto* d = static_cast<std::move_only_function<void(int)>*>(arg);
            if (*d) {
                (*d)(err);
            }
            delete d;
        },
        cb);
    if (rc != 0) {
        if (*cb) {
            (*cb)(rc);
        }
        delete cb;
    }
}

auto AkBdev::Impl::submit_request(spdk_io_channel* /*ch*/, spdk_bdev_io* io) -> void {
    auto& self = *static_cast<AkBdev*>(io->bdev->ctxt);
    if (self._impl->read_only && io->type != SPDK_BDEV_IO_TYPE_READ &&
        io->type != SPDK_BDEV_IO_TYPE_FLUSH) {
        // The bdev layer does not check io_type_supported for every
        // type; a read-only volume refuses changes here too.
        spdk_bdev_io_complete(io, SPDK_BDEV_IO_STATUS_FAILED);
        return;
    }
    switch (io->type) {
        case SPDK_BDEV_IO_TYPE_READ:
            // The bdev layer may hand a read no buffer of its own.
            spdk_bdev_io_get_buf(io, read_buffer, io->u.bdev.num_blocks * io->bdev->blocklen);
            return;
        case SPDK_BDEV_IO_TYPE_WRITE:
            submit(self.engine(), io, IoType::write);
            return;
        case SPDK_BDEV_IO_TYPE_FLUSH:
            submit(self.engine(), io, IoType::flush);
            return;
        case SPDK_BDEV_IO_TYPE_UNMAP:
            submit(self.engine(), io, IoType::unmap);
            return;
        case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
            submit(self.engine(), io, IoType::write_zeroes);
            return;
        default:
            spdk_bdev_io_complete(io, SPDK_BDEV_IO_STATUS_FAILED);
            return;
    }
}

auto AkBdev::Impl::read_buffer(spdk_io_channel* /*ch*/, spdk_bdev_io* io, bool ok) -> void {
    if (!ok) {
        spdk_bdev_io_complete(io, SPDK_BDEV_IO_STATUS_FAILED);
        return;
    }
    submit(static_cast<AkBdev*>(io->bdev->ctxt)->engine(), io, IoType::read);
}

auto AkBdev::Impl::io_type_supported(void* ctx, spdk_bdev_io_type type) -> bool {
    const auto& self = *static_cast<AkBdev*>(ctx);
    switch (type) {
        case SPDK_BDEV_IO_TYPE_READ:
        case SPDK_BDEV_IO_TYPE_FLUSH:
            return true;
        case SPDK_BDEV_IO_TYPE_WRITE:
            return !self._impl->read_only;
        case SPDK_BDEV_IO_TYPE_UNMAP:
        case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
            return !self._impl->read_only && self._engine->params().trim;
        default:
            return false;
    }
}

auto AkBdev::Impl::get_io_channel(void* ctx) -> spdk_io_channel* {
    return spdk_get_io_channel(ctx);
}

// Every descriptor is closed and so every channel, so nothing is in
// flight in SPDK; the engine may still be finishing backend work.
auto AkBdev::Impl::destruct(void* ctx) -> int {
    auto* self = static_cast<AkBdev*>(ctx);
    self->_impl->destruct_thread = spdk_get_thread();
    spdk_io_device_unregister(self, [](void* io_device) {
        auto* s = static_cast<AkBdev*>(io_device);
        s->_engine->close([s] {
            // On the worker: back to the thread SPDK destructed on.
            while (spdk_thread_send_msg(s->_impl->destruct_thread, finish_destruct, s) == -ENOMEM) {
                std::this_thread::yield();
            }
        });
    });
    return 1;  // spdk_bdev_destruct_done follows
}

auto AkBdev::Impl::finish_destruct(void* ctx) -> void {
    auto* self = static_cast<AkBdev*>(ctx);
    spdk_bdev_destruct_done(&self->_impl->bdev, 0);
    delete self;  // the engine is closed; its destructor only drains the queue
}

}  // namespace ak::oar::blk::spdk
