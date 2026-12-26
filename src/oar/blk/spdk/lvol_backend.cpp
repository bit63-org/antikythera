// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/spdk/lvol_backend.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <thread>
#include <utility>

#include <sys/eventfd.h>
#include <unistd.h>

extern "C" {
#include <spdk/bdev.h>
#include <spdk/blob.h>
#include <spdk/blob_bdev.h>
#include <spdk/env.h>
#include <spdk/thread.h>
}

namespace ak::oar::blk::spdk {

namespace {

// A C callback argument that owns a move-only function, called once.
template<typename... A> struct Callback {
    using Fn = std::move_only_function<void(A...)>;
    [[nodiscard]] static auto arg(Fn f) -> void* { return new Fn(std::move(f)); }
    static auto call(void* p, A... a) -> void {
        const std::unique_ptr<Fn> f{static_cast<Fn*>(p)};
        (*f)(a...);
    }
};
using OpDone = Callback<int>;
using BlobDone = Callback<spdk_blob*, int>;
using IdDone = Callback<spdk_blob_id, int>;
using StoreHandle = Callback<spdk_blob_store*, int>;

// SPDK DMA-able memory for one transfer, freed when it goes.
class Dma {
public:
    explicit Dma(std::size_t size) : _p{spdk_dma_zmalloc(size, 0x1000, nullptr)}, _size{size} {}
    Dma(const Dma&) = delete;
    auto operator=(const Dma&) -> Dma& = delete;
    Dma(Dma&& o) noexcept : _p{std::exchange(o._p, nullptr)}, _size{o._size} {}
    auto operator=(Dma&& o) noexcept -> Dma& {
        if (this != &o) {
            if (_p != nullptr) {
                spdk_dma_free(_p);
            }
            _p = std::exchange(o._p, nullptr);
            _size = o._size;
        }
        return *this;
    }
    ~Dma() {
        if (_p != nullptr) {
            spdk_dma_free(_p);
        }
    }
    [[nodiscard]] auto ok() const noexcept -> bool { return _p != nullptr; }
    [[nodiscard]] auto get() const noexcept -> void* { return _p; }
    [[nodiscard]] auto bytes() const noexcept -> std::span<std::byte> {
        return {static_cast<std::byte*>(_p), _size};
    }

private:
    void* _p;
    std::size_t _size;
};

auto base_event(spdk_bdev_event_type /*type*/, spdk_bdev* /*bdev*/, void* /*ctx*/) -> void {
    // A drive pulled out from under the store: its I/O fails from here on
    // and the storage VM reports the drive lost (task 11).
}

auto set_type(spdk_bs_opts& o) -> void {
    std::memset(o.bstype.bstype, 0, sizeof(o.bstype.bstype));
    std::memcpy(o.bstype.bstype, volume_store_type.data(), volume_store_type.size());
}

auto le_id(std::uint64_t id) -> std::array<std::byte, 8> {
    std::array<std::byte, 8> out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out.at(i) = static_cast<std::byte>((id >> (8 * i)) & 0xFFU);
    }
    return out;
}

auto volume_id_of(spdk_blob* blob) -> std::optional<std::uint64_t> {
    const void* value = nullptr;
    size_t len = 0;
    const std::string name{volume_id_xattr};
    if (spdk_blob_get_xattr_value(blob, name.c_str(), &value, &len) != 0 || len != 8) {
        return std::nullopt;
    }
    std::uint64_t id = 0;
    const auto* b = static_cast<const std::uint8_t*>(value);
    for (std::size_t i = 0; i < 8; ++i) {
        id |= std::uint64_t{b[i]} << (8 * i);
    }
    return id;
}

auto failure(LvolFailure::Kind k, int rc = 0) -> std::unexpected<LvolFailure> {
    return std::unexpected(LvolFailure{.kind = k, .rc = rc});
}

}  // namespace

auto to_string(LvolFailure::Kind k) noexcept -> const char* {
    switch (k) {
        case LvolFailure::Kind::bad_metadata:
            return "bad_metadata";
        case LvolFailure::Kind::image_volume:
            return "image_volume";
        case LvolFailure::Kind::exists:
            return "exists";
        case LvolFailure::Kind::not_found:
            return "not_found";
        case LvolFailure::Kind::busy:
            return "busy";
        case LvolFailure::Kind::size_mismatch:
            return "size_mismatch";
        case LvolFailure::Kind::io:
            return "io";
    }
    return "unknown";
}

// --- VolumeStore ---------------------------------------------------------

// The multi-step operations, as heap objects that walk their steps.
struct VolumeStore::Ops {
    // load(): every blob, for the volume index.
    struct Index {
        std::unique_ptr<VolumeStore> store;
        StoreDone done;

        static auto next(void* arg, spdk_blob* blob, int rc) -> void {
            auto* self = static_cast<Index*>(arg);
            if (rc == -ENOENT) {  // past the last blob
                auto done = std::move(self->done);
                auto store = std::move(self->store);
                delete self;
                done(std::move(store));
                return;
            }
            if (rc != 0) {
                auto done = std::move(self->done);
                VolumeStore::unload(std::move(self->store),
                                    [d = std::move(done), rc](int /*unloaded*/) mutable {
                                        d(std::unexpected(rc));
                                    });
                delete self;
                return;
            }
            if (const auto id = volume_id_of(blob)) {
                self->store->_ids[*id] = spdk_blob_get_id(blob);
            }
            spdk_bs_iter_next(self->store->_bs, blob, next, self);
        }
    };

    // Reads and checks a volume's header from an open blob.
    static auto read_header(
        VolumeStore& s, spdk_blob* blob,
        std::move_only_function<void(std::expected<VolumeMetadata, LvolFailure>)> done) -> void {
        auto dma = std::make_shared<Dma>(metadata_block_size);
        if (!dma->ok()) {
            done(failure(LvolFailure::Kind::io, -ENOMEM));
            return;
        }
        const std::uint64_t unit = spdk_bs_get_io_unit_size(s._bs);
        spdk_blob_io_read(
            blob, s._channel, dma->get(), 0, metadata_block_size / unit, OpDone::call,
            OpDone::arg([dma, d = std::move(done)](int rc) mutable {
                if (rc != 0) {
                    d(failure(LvolFailure::Kind::io, rc));
                    return;
                }
                auto m = decode_metadata(dma->bytes());
                if (!m) {
                    d(std::unexpected(LvolFailure{.kind = LvolFailure::Kind::bad_metadata,
                                                  .metadata = m.error()}));
                    return;
                }
                d(std::move(*m));
            }));
    }

    // Writes one 4 KiB block at the blob's start and flushes the drive.
    static auto write_block(VolumeStore& s, spdk_blob* blob, std::span<const std::byte> block,
                            std::move_only_function<void(int)> done) -> void {
        auto dma = std::make_shared<Dma>(metadata_block_size);
        if (!dma->ok()) {
            done(-ENOMEM);
            return;
        }
        std::ranges::copy(block, dma->bytes().begin());
        const std::uint64_t unit = spdk_bs_get_io_unit_size(s._bs);
        spdk_blob_io_write(blob, s._channel, dma->get(), 0, metadata_block_size / unit,
                           OpDone::call,
                           OpDone::arg([&s, dma, d = std::move(done)](int rc) mutable {
                               if (rc != 0) {
                                   d(rc);
                                   return;
                               }
                               flush(s, std::move(d));
                           }));
    }

    // Makes the drive's completed writes durable; at once on a drive
    // with no volatile cache.
    static auto flush(VolumeStore& s, std::move_only_function<void(int)> done) -> void {
        if (!s._drive_flushes) {
            done(0);
            return;
        }
        spdk_bdev* bdev = spdk_bdev_desc_get_bdev(s._flush_desc);
        void* arg = OpDone::arg(std::move(done));
        const int rc = spdk_bdev_flush_blocks(
            s._flush_desc, s._flush_channel, 0, spdk_bdev_get_num_blocks(bdev),
            [](spdk_bdev_io* io, bool ok, void* a) {
                spdk_bdev_free_io(io);
                OpDone::call(a, ok ? 0 : -EIO);
            },
            arg);
        if (rc != 0) {
            OpDone::call(arg, rc);
        }
    }

    // Opens the drive for the store's flushes, and its blobstore device.
    static auto open_drive(std::string_view base_bdev)
        -> std::expected<std::pair<spdk_bdev_desc*, spdk_bs_dev*>, int> {
        const std::string name{base_bdev};
        spdk_bdev_desc* desc = nullptr;
        if (const int rc = spdk_bdev_open_ext(name.c_str(), true, base_event, nullptr, &desc);
            rc != 0) {
            return std::unexpected(rc);
        }
        spdk_bs_dev* dev = nullptr;
        if (const int rc = spdk_bdev_create_bs_dev_ext(name.c_str(), base_event, nullptr, &dev);
            rc != 0) {
            spdk_bdev_close(desc);
            return std::unexpected(rc);
        }
        return std::pair{desc, dev};
    }

    // The checks open() and create() share: the drive's I/O unit must
    // divide the volume's logical block, and the blob must hold it all.
    static auto fits(VolumeStore& s, spdk_blob* blob, const VolumeMetadata& m)
        -> std::expected<void, LvolFailure> {
        if (m.image) {
            return failure(LvolFailure::Kind::image_volume);
        }
        if (m.logical_block_size % spdk_bs_get_io_unit_size(s._bs) != 0) {
            return std::unexpected(LvolFailure{.kind = LvolFailure::Kind::bad_metadata,
                                               .metadata = MetadataError::bad_block_size});
        }
        const std::uint64_t need = volume_data_offset + (m.capacity_sectors * sector_size);
        if (blob != nullptr && spdk_blob_get_num_clusters(blob) * s.cluster_bytes() < need) {
            return failure(LvolFailure::Kind::size_mismatch);
        }
        return {};
    }

    static auto backend(VolumeStore& s, spdk_blob* blob, VolumeMetadata m)
        -> std::expected<std::unique_ptr<LvolBackend>, LvolFailure> {
        const int fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (fd < 0) {
            return failure(LvolFailure::Kind::io, -errno);
        }
        s._open.insert(m.volume_id);
        return std::unique_ptr<LvolBackend>{new LvolBackend{s, blob, std::move(m), fd}};
    }
};

VolumeStore::VolumeStore(spdk_bdev_desc* flush_desc, spdk_blob_store* bs)
    : _bs{bs},
      _channel{spdk_bs_alloc_io_channel(bs)},
      _flush_desc{flush_desc},
      _flush_channel{spdk_bdev_get_io_channel(flush_desc)},
      _drive_flushes{spdk_bdev_io_type_supported(spdk_bdev_desc_get_bdev(flush_desc),
                                                 SPDK_BDEV_IO_TYPE_FLUSH)},
      _thread{spdk_get_thread()} {}

VolumeStore::~VolumeStore() {
    if (_channel != nullptr) {
        spdk_bs_free_io_channel(_channel);
    }
    if (_flush_channel != nullptr) {
        spdk_put_io_channel(_flush_channel);
    }
    spdk_bdev_close(_flush_desc);
}

auto VolumeStore::init(std::string_view base_bdev, std::uint32_t cluster_bytes, StoreDone done)
    -> void {
    if (cluster_bytes == 0 || (cluster_bytes & (cluster_bytes - 1)) != 0) {
        done(std::unexpected(-EINVAL));
        return;
    }
    auto drive = Ops::open_drive(base_bdev);
    if (!drive) {
        done(std::unexpected(drive.error()));
        return;
    }
    auto [desc, dev] = *drive;
    spdk_bs_opts o{};
    spdk_bs_opts_init(&o, sizeof(o));
    o.cluster_sz = cluster_bytes;
    o.clear_method = BS_CLEAR_WITH_UNMAP;
    set_type(o);
    // On failure the blobstore destroys `dev` itself.
    spdk_bs_init(dev, &o, StoreHandle::call,
                 StoreHandle::arg([desc, d = std::move(done)](spdk_blob_store* bs, int rc) mutable {
                     if (rc != 0) {
                         spdk_bdev_close(desc);
                         d(std::unexpected(rc));
                         return;
                     }
                     d(std::unique_ptr<VolumeStore>{new VolumeStore{desc, bs}});
                 }));
}

auto VolumeStore::load(std::string_view base_bdev, StoreDone done) -> void {
    auto drive = Ops::open_drive(base_bdev);
    if (!drive) {
        done(std::unexpected(drive.error()));
        return;
    }
    auto [desc, dev] = *drive;
    spdk_bs_opts o{};
    spdk_bs_opts_init(&o, sizeof(o));
    set_type(o);
    spdk_bs_load(dev, &o, StoreHandle::call,
                 StoreHandle::arg([desc, d = std::move(done)](spdk_blob_store* bs, int rc) mutable {
                     if (rc != 0) {
                         spdk_bdev_close(desc);
                         d(std::unexpected(rc));
                         return;
                     }
                     auto* index = new Ops::Index{
                         std::unique_ptr<VolumeStore>{new VolumeStore{desc, bs}}, std::move(d)};
                     spdk_bs_iter_first(bs, Ops::Index::next, index);
                 }));
}

auto VolumeStore::unload(std::unique_ptr<VolumeStore> store,
                         std::move_only_function<void(int)> done) -> void {
    spdk_blob_store* bs = store->_bs;
    store.reset();  // channels first: unload refuses a store with channels open
    spdk_bs_unload(bs, OpDone::call, OpDone::arg(std::move(done)));
}

auto VolumeStore::volumes() const -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> out;
    out.reserve(_ids.size());
    for (const auto& [id, blob] : _ids) {
        out.push_back(id);
    }
    return out;
}

auto VolumeStore::cluster_bytes() const noexcept -> std::uint64_t {
    return spdk_bs_get_cluster_size(_bs);
}

auto VolumeStore::total_bytes() const noexcept -> std::uint64_t {
    return spdk_bs_total_data_cluster_count(_bs) * cluster_bytes();
}

auto VolumeStore::free_bytes() const noexcept -> std::uint64_t {
    return spdk_bs_free_cluster_count(_bs) * cluster_bytes();
}

auto VolumeStore::closed(std::uint64_t volume_id) -> void {
    _open.erase(volume_id);
}

auto VolumeStore::create(const VolumeMetadata& m, BackendDone done) -> void {
    if (m.image) {
        done(failure(LvolFailure::Kind::image_volume));
        return;
    }
    auto block = encode_metadata(m);
    if (!block) {
        done(std::unexpected(
            LvolFailure{.kind = LvolFailure::Kind::bad_metadata, .metadata = block.error()}));
        return;
    }
    if (_ids.contains(m.volume_id)) {
        done(failure(LvolFailure::Kind::exists));
        return;
    }
    if (auto ok = Ops::fits(*this, nullptr, m); !ok) {
        done(std::unexpected(ok.error()));
        return;
    }
    const std::uint64_t bytes = volume_data_offset + (m.capacity_sectors * sector_size);
    const std::uint64_t cluster = cluster_bytes();

    // The ID goes in as an xattr; SPDK copies it during the call.
    const auto id_bytes = le_id(m.volume_id);
    std::string xattr_name{volume_id_xattr};
    std::array<char*, 1> names{xattr_name.data()};
    struct Value {
        const std::array<std::byte, 8>* bytes;
    } value{&id_bytes};
    spdk_blob_opts o{};
    spdk_blob_opts_init(&o, sizeof(o));
    o.num_clusters = (bytes + cluster - 1) / cluster;
    o.thin_provision = true;
    o.clear_method = BLOB_CLEAR_WITH_UNMAP;
    o.xattrs.count = 1;
    o.xattrs.names = names.data();
    o.xattrs.ctx = &value;
    o.xattrs.get_value = [](void* ctx, const char* /*name*/, const void** v, size_t* len) {
        *v = static_cast<Value*>(ctx)->bytes->data();
        *len = 8;
    };

    auto meta = std::make_shared<VolumeMetadata>(m);
    auto header = std::make_shared<std::array<std::byte, metadata_block_size>>(*block);
    spdk_bs_create_blob_ext(
        _bs, &o, IdDone::call,
        IdDone::arg([this, meta, header, d = std::move(done)](spdk_blob_id id, int rc) mutable {
            if (rc != 0) {
                d(failure(LvolFailure::Kind::io, rc));
                return;
            }
            // Undoes the create when a later step fails.
            auto undo = [this, id](std::move_only_function<void()> then) {
                spdk_bs_delete_blob(_bs, id, OpDone::call,
                                    OpDone::arg([t = std::move(then)](int) mutable { t(); }));
            };
            spdk_bs_open_blob(
                _bs, id, BlobDone::call,
                BlobDone::arg([this, id, meta, header, undo, d = std::move(d)](spdk_blob* blob,
                                                                               int orc) mutable {
                    if (orc != 0) {
                        undo([d = std::move(d), orc]() mutable {
                            d(failure(LvolFailure::Kind::io, orc));
                        });
                        return;
                    }
                    Ops::write_block(
                        *this, blob, *header,
                        [this, id, blob, meta, undo, d = std::move(d)](int wrc) mutable {
                            if (wrc != 0) {
                                spdk_blob_close(
                                    blob, OpDone::call,
                                    OpDone::arg([undo, d = std::move(d), wrc](int) mutable {
                                        undo([d = std::move(d), wrc]() mutable {
                                            d(failure(LvolFailure::Kind::io, wrc));
                                        });
                                    }));
                                return;
                            }
                            _ids[meta->volume_id] = id;
                            d(Ops::backend(*this, blob, *meta));
                        });
                }));
        }));
}

auto VolumeStore::open(std::uint64_t volume_id, BackendDone done) -> void {
    const auto it = _ids.find(volume_id);
    if (it == _ids.end()) {
        done(failure(LvolFailure::Kind::not_found));
        return;
    }
    if (_open.contains(volume_id)) {
        done(failure(LvolFailure::Kind::busy));
        return;
    }
    // Held until the header is checked, so a second open() waits its turn.
    _open.insert(volume_id);
    spdk_bs_open_blob(
        _bs, it->second, BlobDone::call,
        BlobDone::arg([this, volume_id, d = std::move(done)](spdk_blob* blob, int rc) mutable {
            if (rc != 0) {
                _open.erase(volume_id);
                d(failure(LvolFailure::Kind::io, rc));
                return;
            }
            Ops::read_header(
                *this, blob,
                [this, volume_id, blob,
                 d = std::move(d)](std::expected<VolumeMetadata, LvolFailure> m) mutable {
                    _open.erase(volume_id);
                    std::expected<void, LvolFailure> ok{};
                    if (m) {
                        ok = Ops::fits(*this, blob, *m);
                    } else {
                        ok = std::unexpected(m.error());
                    }
                    if (ok && m->volume_id != volume_id) {
                        // The xattr and the header disagree: not ours to serve.
                        ok = std::unexpected(LvolFailure{.kind = LvolFailure::Kind::bad_metadata,
                                                         .metadata = MetadataError::zero_id});
                    }
                    if (!ok) {
                        spdk_blob_close(blob, OpDone::call,
                                        OpDone::arg([d = std::move(d), e = ok.error()](
                                                        int) mutable { d(std::unexpected(e)); }));
                        return;
                    }
                    d(Ops::backend(*this, blob, std::move(*m)));
                });
        }));
}

auto VolumeStore::erase(std::uint64_t volume_id, EraseDone done) -> void {
    const auto it = _ids.find(volume_id);
    if (it == _ids.end()) {
        done(failure(LvolFailure::Kind::not_found));
        return;
    }
    if (_open.contains(volume_id)) {
        done(failure(LvolFailure::Kind::busy));
        return;
    }
    _open.insert(volume_id);  // nobody opens it while it goes
    const spdk_blob_id id = it->second;
    spdk_bs_open_blob(
        _bs, id, BlobDone::call,
        BlobDone::arg([this, volume_id, id, d = std::move(done)](spdk_blob* blob, int rc) mutable {
            if (rc != 0) {
                _open.erase(volume_id);
                d(failure(LvolFailure::Kind::io, rc));
                return;
            }
            static const std::array<std::byte, metadata_block_size> zeros{};
            Ops::write_block(
                *this, blob, zeros, [this, volume_id, id, blob, d = std::move(d)](int wrc) mutable {
                    spdk_blob_close(
                        blob, OpDone::call,
                        OpDone::arg([this, volume_id, id, wrc, d = std::move(d)](int) mutable {
                            if (wrc != 0) {
                                _open.erase(volume_id);
                                d(failure(LvolFailure::Kind::io, wrc));
                                return;
                            }
                            // The header is gone: the volume is erased
                            // whatever the delete does next.
                            _ids.erase(volume_id);
                            spdk_bs_delete_blob(
                                _bs, id, OpDone::call,
                                OpDone::arg([this, volume_id, d = std::move(d)](int drc) mutable {
                                    _open.erase(volume_id);
                                    if (drc != 0) {
                                        d(failure(LvolFailure::Kind::io, drc));
                                        return;
                                    }
                                    d({});
                                }));
                        }));
                });
        }));
}

// --- LvolBackend ---------------------------------------------------------

struct LvolBackend::CloseMessage {
    VolumeStore* store;
    spdk_blob* blob;
    std::uint64_t id;
};

struct LvolBackend::Request {
    enum class Op : std::uint8_t {
        read,
        write,
        flush,
        zeroes
    };
    Op op{Op::read};
    std::uint64_t offset{0};  // volume bytes
    std::uint64_t length{0};
    std::span<std::byte> out{};  // a read's destination, on the worker side
    Dma dma{0};
    BackendCompletion done{};
    int rc{0};
    LvolBackend* self{nullptr};
};

LvolBackend::LvolBackend(VolumeStore& store, spdk_blob* blob, VolumeMetadata m, int wake_fd)
    : _store{store},
      _blob{blob},
      _metadata{std::move(m)},
      _io_unit{spdk_bs_get_io_unit_size(store._bs)},
      _wake_fd{wake_fd},
      _close{std::make_unique<CloseMessage>(&store, blob, _metadata.volume_id)} {}

LvolBackend::~LvolBackend() {
    // Requests on the store's thread still write into their DMA buffers
    // and into `_done`: let them land, then drop their completions.
    while (true) {
        {
            const std::lock_guard lock{_mutex};
            if (_outstanding == 0) {
                break;
            }
        }
        std::this_thread::yield();
    }
    _done.clear();
    ::close(_wake_fd);
    CloseMessage* c = _close.release();
    while (spdk_thread_send_msg(
               _store._thread,
               [](void* arg) {
                   auto* cl = static_cast<CloseMessage*>(arg);
                   spdk_blob_close(cl->blob, OpDone::call, OpDone::arg([](int) {}));
                   cl->store->closed(cl->id);
                   delete cl;
               },
               c) == -ENOMEM) {
        std::this_thread::yield();
    }
}

auto LvolBackend::size_bytes() const noexcept -> std::uint64_t {
    return _metadata.capacity_sectors * sector_size;
}

auto LvolBackend::in_range(std::uint64_t offset, std::uint64_t len) const noexcept -> bool {
    return offset <= size_bytes() && len <= size_bytes() - offset && offset % _io_unit == 0 &&
           len % _io_unit == 0;
}

auto LvolBackend::submit_read(std::uint64_t offset, std::span<std::byte> out,
                              BackendCompletion done) -> void {
    if (!in_range(offset, out.size())) {
        done(std::unexpected(BackendError::out_of_range));
        return;
    }
    auto r = std::make_unique<Request>();
    r->op = Request::Op::read;
    r->offset = offset;
    r->length = out.size();
    r->out = out;
    r->dma = Dma{out.size()};
    if (!r->dma.ok()) {
        done(std::unexpected(BackendError::io));
        return;
    }
    r->done = std::move(done);
    start(std::move(r));
}

auto LvolBackend::submit_write(std::uint64_t offset, std::span<const std::byte> in,
                               BackendCompletion done) -> void {
    if (!in_range(offset, in.size())) {
        done(std::unexpected(BackendError::out_of_range));
        return;
    }
    auto r = std::make_unique<Request>();
    r->op = Request::Op::write;
    r->offset = offset;
    r->length = in.size();
    r->dma = Dma{in.size()};
    if (!r->dma.ok()) {
        done(std::unexpected(BackendError::io));
        return;
    }
    std::ranges::copy(in, r->dma.bytes().begin());
    r->done = std::move(done);
    start(std::move(r));
}

auto LvolBackend::submit_flush(BackendCompletion done) -> void {
    auto r = std::make_unique<Request>();
    r->op = Request::Op::flush;
    r->done = std::move(done);
    start(std::move(r));
}

auto LvolBackend::submit_discard(std::uint64_t offset, std::uint64_t length, BackendCompletion done)
    -> void {
    submit_write_zeroes(offset, length, std::move(done));
}

auto LvolBackend::submit_write_zeroes(std::uint64_t offset, std::uint64_t length,
                                      BackendCompletion done) -> void {
    if (!in_range(offset, length)) {
        done(std::unexpected(BackendError::out_of_range));
        return;
    }
    auto r = std::make_unique<Request>();
    r->op = Request::Op::zeroes;
    r->offset = offset;
    r->length = length;
    r->done = std::move(done);
    start(std::move(r));
}

// On the worker: hands the request to the store's thread.
auto LvolBackend::start(std::unique_ptr<Request> r) -> void {
    r->self = this;
    {
        const std::lock_guard lock{_mutex};
        ++_outstanding;
    }
    const auto run = [](void* arg) {
        std::unique_ptr<Request> req{static_cast<Request*>(arg)};
        LvolBackend& b = *req->self;
        VolumeStore& s = b._store;
        const std::uint64_t unit = b._io_unit;
        const std::uint64_t first = (volume_data_offset + req->offset) / unit;
        const std::uint64_t count = req->length / unit;
        const auto cb = [](void* a, int rc) {
            std::unique_ptr<Request> q{static_cast<Request*>(a)};
            q->rc = rc;
            q->self->finished(std::move(q));
        };
        switch (req->op) {
            case Request::Op::read: {
                void* p = req->dma.get();
                spdk_blob_io_read(b._blob, s._channel, p, first, count, cb, req.release());
                return;
            }
            case Request::Op::write: {
                void* p = req->dma.get();
                spdk_blob_io_write(b._blob, s._channel, p, first, count, cb, req.release());
                return;
            }
            case Request::Op::zeroes:
                spdk_blob_io_write_zeroes(b._blob, s._channel, first, count, cb, req.release());
                return;
            case Request::Op::flush: {
                Request* q = req.release();
                VolumeStore::Ops::flush(s, [q](int rc) {
                    std::unique_ptr<Request> fq{q};
                    fq->rc = rc;
                    fq->self->finished(std::move(fq));
                });
                return;
            }
        }
    };
    Request* raw = r.release();
    while (spdk_thread_send_msg(_store._thread, run, raw) == -ENOMEM) {
        std::this_thread::yield();
    }
}

// On the store's thread: the result goes back to the worker.
auto LvolBackend::finished(std::unique_ptr<Request> r) -> void {
    if (r->op == Request::Op::read && r->rc == 0) {
        std::ranges::copy(r->dma.bytes(), r->out.begin());
    }
    r->dma = Dma{0};  // back to SPDK's pool now, not on the worker
    {
        const std::lock_guard lock{_mutex};
        _done.push_back(std::move(r));
        --_outstanding;
    }
    const std::uint64_t one = 1;
    static_cast<void>(::write(_wake_fd, &one, sizeof(one)));
}

auto LvolBackend::poll() -> bool {
    std::uint64_t v = 0;
    static_cast<void>(::read(_wake_fd, &v, sizeof(v)));
    std::vector<std::unique_ptr<Request>> ready;
    {
        const std::lock_guard lock{_mutex};
        ready.swap(_done);
    }
    for (auto& r : ready) {
        auto done = std::move(r->done);
        done(r->rc == 0 ? BackendResult{} : std::unexpected(BackendError::io));
    }
    const std::lock_guard lock{_mutex};
    return _outstanding != 0 || !_done.empty();
}

}  // namespace ak::oar::blk::spdk
