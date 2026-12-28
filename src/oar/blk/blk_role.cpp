// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/blk_role.hpp"

#include <algorithm>
#include <format>
#include <limits>
#include <utility>

#include "oar/blk/file_backend.hpp"
#include "objstore/image_manifest.hpp"
#include "proto/report.hpp"

namespace ak::oar::blk {

namespace {

namespace oar = helm::oar;

// The placeholder's whole "volume": one 4 KiB block nobody can read.
constexpr std::uint64_t placeholder_sectors = 8;
constexpr std::uint64_t placeholder_bytes = placeholder_sectors * sector_size;
constexpr std::string_view placeholder_serial = "akv-none";

// Every access fails: the placeholder never holds a key, so its requests
// never get this far, and if one did it would still reach nothing.
class NullBackend final : public SyncBlockBackend {
public:
    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override {
        return placeholder_bytes;
    }
    [[nodiscard]] auto read(std::uint64_t /*offset*/, std::span<std::byte> /*out*/)
        -> std::expected<void, BackendError> override {
        return std::unexpected(BackendError::io);
    }
    [[nodiscard]] auto write(std::uint64_t /*offset*/, std::span<const std::byte> /*in*/)
        -> std::expected<void, BackendError> override {
        return std::unexpected(BackendError::io);
    }
    [[nodiscard]] auto flush() -> std::expected<void, BackendError> override {
        return std::unexpected(BackendError::io);
    }
};

// FLR wipes the function's key; for an image volume the backend's copy
// goes too, and the overlay with it.
auto on_flr(VirtioBlkFunction& f, LazyImageBackend* image = nullptr,
            HydratingBackend* hydrating = nullptr) -> std::function<void()> {
    return [fn = &f, image, hydrating] {
        fn->function_reset();
        if (image != nullptr) {
            image->drop_keys();
        }
        if (hydrating != nullptr) {
            hydrating->drop_keys();
        }
    };
}

}  // namespace

auto volume_serial(std::uint64_t volume_id) -> std::string {
    return std::format("akv-{:016x}", volume_id);
}

auto BlkRole::create(RoleConfig config, const std::vector<FunctionTransport*>& transports)
    -> std::expected<std::unique_ptr<BlkRole>, std::string> {
    if (transports.empty() || transports.size() > std::numeric_limits<oar::FunctionNumber>::max()) {
        return std::unexpected("need between 1 and 65535 functions");
    }
    if (config.image_max_in_flight == 0 || config.image_max_in_flight > config.queue_size) {
        return std::unexpected("image_max_in_flight must be between 1 and queue_size");
    }
    if (!config.clock) {
        config.clock = [] { return RoleConfig::Clock::now(); };
    }
    std::unique_ptr<BlkRole> role{new BlkRole{std::move(config)}};
    role->_started = role->_config.clock();
    role->_slots.resize(transports.size());
    for (std::size_t i = 0; i < transports.size(); ++i) {
        Slot& s = role->_slots[i];
        s.transport = transports[i];
        if (s.transport == nullptr) {
            return std::unexpected(std::format("function {}: no transport", i));
        }
        const VolumeGeometry g{.capacity_sectors = placeholder_sectors,
                               .logical_block_size = sector_size,
                               .read_only = false,
                               .seg_max = role->_config.seg_max,
                               .max_transfer_bytes = role->_config.max_transfer_bytes};
        auto f =
            VirtioBlkFunction::create(role->params(g, placeholder_serial), s.transport->memory(),
                                      s.transport->interrupts(), std::make_unique<NullBackend>());
        if (!f) {
            return std::unexpected(std::format("function {}: {}", i, to_string(f.error())));
        }
        s.placeholder = std::move(*f);
        if (auto ok = s.transport->serve(s.placeholder->pci(), on_flr(*s.placeholder)); !ok) {
            return std::unexpected(std::format("function {}: {}", i, ok.error()));
        }
    }
    return role;
}

BlkRole::~BlkRole() = default;

auto BlkRole::params(const VolumeGeometry& geometry, std::string_view serial,
                     std::uint16_t max_in_flight) const -> BlkParams {
    return BlkParams{.geometry = geometry,
                     .num_queues = _config.num_queues,
                     .queue_size = _config.queue_size,
                     .budget = _config.budget,
                     .serial = serial,
                     .max_in_flight = max_in_flight};
}

auto BlkRole::volume_path(std::uint64_t volume_id) const -> std::filesystem::path {
    return _config.volume_dir / std::format("vol-{:016x}.akv", volume_id);
}

auto BlkRole::slot(oar::FunctionNumber fn) -> Slot* {
    return fn < _slots.size() ? &_slots[fn] : nullptr;
}

auto BlkRole::slot_of_volume(std::uint64_t volume) -> Slot* {
    for (auto& s : _slots) {
        if (s.active && s.volume == volume) {
            return &s;
        }
    }
    return nullptr;
}

auto BlkRole::attached(oar::FunctionNumber fn) const -> std::optional<std::uint64_t> {
    if (fn >= _slots.size() || !_slots[fn].active) {
        return std::nullopt;
    }
    return _slots[fn].volume;
}

auto BlkRole::function(oar::FunctionNumber fn) -> VirtioBlkFunction* {
    Slot* s = slot(fn);
    return s == nullptr ? nullptr : s->active.get();
}

auto BlkRole::close(Slot& s) -> bool {
    if (!s.active) {
        return true;
    }
    s.active->drop_key();
    if (s.image != nullptr) {
        s.image->drop_keys();
    }
    if (s.hydrating != nullptr) {
        s.hydrating->drop_keys();
    }
    // The placeholder goes back first, so the transport never points at a
    // destroyed function.
    s.placeholder->function_reset();
    if (auto ok = s.transport->serve(s.placeholder->pci(), on_flr(*s.placeholder)); !ok) {
        return false;
    }
    s.image = nullptr;
    s.network = nullptr;
    s.hydrating = nullptr;
    s.khold = nullptr;
    s.mirror = nullptr;
    s.target = {};
    s.target_network = nullptr;
    s.target_khold = nullptr;
    s.attachment_id = 0;
    s.generation = 0;
    s.active.reset();
    s.volume = 0;
    return true;
}

auto BlkRole::open_image(std::uint32_t store_id, const objstore::ImageDigest& name)
    -> std::expected<OpenedImage, std::string> {
    return blk::open_image(_images, store_id, name);
}

auto BlkRole::open_image_volume(const VolumeMetadata& m)
    -> std::expected<std::unique_ptr<LazyImageBackend>, std::string> {
    return blk::open_image_volume(
        _images, m, _config.overlay_dir.empty() ? _config.volume_dir : _config.overlay_dir);
}

// ---- functions -------------------------------------------------------------

auto BlkRole::function_inventory() -> std::expected<oar::Inventory, oar::Status> {
    oar::Inventory inv{.role = oar::Role::blk, .vtep = {}, .functions = {}};
    for (std::size_t i = 0; i < _slots.size(); ++i) {
        inv.functions.push_back(
            {.fn = static_cast<oar::FunctionNumber>(i), .type = helm::FunctionType::blk_fn});
    }
    return inv;
}

auto BlkRole::prepare_function(const oar::PrepareFunction& request) -> oar::Status {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return oar::Status::unknown_function;
    }
    const auto* cfg = std::get_if<oar::BlkConfig>(&request.config);
    if (request.type != helm::FunctionType::blk_fn || cfg == nullptr) {
        return oar::Status::wrong_type;
    }
    // This role's functions are virtio-blk; the other interfaces come from a
    // storage VM's oar-blk (.kiro/specs/storage-vm-nvme/ tasks 9 and 17).
    if (cfg->guest_interface() != proto::GuestBlockInterface::virtio_blk) {
        return oar::Status::unsupported;
    }
    if (s->active || slot_of_volume(cfg->volume_id) != nullptr || copying(cfg->volume_id)) {
        return oar::Status::busy;
    }
    if (cfg->network()) {
        return prepare_network(*s, *cfg);
    }
    const auto m = FileBackend::read_metadata(volume_path(cfg->volume_id));
    if (!m || m->volume_id != cfg->volume_id || m->owner_vm != request.vm_id) {
        return oar::Status::failed;
    }
    std::unique_ptr<BlockBackend> backend;
    LazyImageBackend* image = nullptr;
    if (m->image) {
        auto lazy = open_image_volume(*m);
        if (!lazy) {
            return oar::Status::failed;
        }
        image = lazy->get();
        backend = std::move(*lazy);
    } else {
        auto file = FileBackend::open(volume_path(cfg->volume_id));
        // The file was read just now; refuse one that changed underneath.
        if (!file || (*file)->metadata() != *m) {
            return oar::Status::failed;
        }
        backend = std::move(*file);
    }
    const VolumeGeometry g{.capacity_sectors = m->capacity_sectors,
                           .logical_block_size = m->logical_block_size,
                           .read_only = false,
                           .seg_max = _config.seg_max,
                           .max_transfer_bytes = _config.max_transfer_bytes};
    const std::string serial = volume_serial(cfg->volume_id);
    // An image volume's misses park in the backend; let the rest of the
    // ring go on past them.
    const std::uint16_t in_flight = image != nullptr ? _config.image_max_in_flight : 1;
    auto f = VirtioBlkFunction::create(params(g, serial, in_flight), s->transport->memory(),
                                       s->transport->interrupts(), std::move(backend));
    if (!f) {
        return oar::Status::failed;
    }
    return serve_active(*s, std::move(*f), cfg->volume_id, image);
}

auto BlkRole::serve_active(Slot& s, std::unique_ptr<VirtioBlkFunction> f, std::uint64_t volume,
                           LazyImageBackend* image, HydratingBackend* hydrating) -> oar::Status {
    // Until helm's key arrives (after the VMM opened the function), the
    // guest's requests wait in the rings.
    f->await_key();
    if (auto ok = s.transport->serve(f->pci(), on_flr(*f, image, hydrating)); !ok) {
        // Back to the placeholder; if even that fails the transport is lost.
        static_cast<void>(s.transport->serve(s.placeholder->pci(), on_flr(*s.placeholder)));
        return oar::Status::failed;
    }
    s.active = std::move(f);
    s.volume = volume;
    s.image = image;
    s.hydrating = hydrating;
    return oar::Status::ok;
}

auto BlkRole::prepare_network(Slot& s, const oar::BlkConfig& cfg) -> oar::Status {
    if (!_network.enabled()) {
        return oar::Status::unsupported;
    }
    if (!_config.storage_tls) {
        return oar::Status::failed;  // not enrolled yet: no certificate to present
    }
    auto att =
        _network.open_attachment(cfg.volume_id, cfg.attachment_id, cfg.generation,
                                 *_config.storage_tls, _config.initiator, _config.khold_initiator);
    if (!att) {
        return att.error();
    }
    const std::uint32_t sectors_per_block = att->block_size / oar::sector_size;
    VolumeGeometry g{.capacity_sectors = att->capacity_blocks * sectors_per_block,
                     .logical_block_size = att->block_size,
                     .read_only = att->read_only,
                     .seg_max = _config.seg_max,
                     .max_transfer_bytes = _config.max_transfer_bytes};
    if (att->trim) {
        g.trim = true;
        // Whole logical blocks, at least one.
        g.max_trim_sectors = std::max<std::uint32_t>(
            sectors_per_block, (_config.max_trim_bytes / att->block_size) * sectors_per_block);
    }
    std::unique_ptr<BlockBackend> served = std::move(att->backend);
    // A hold volume restored from an image under another key (task 23):
    // oar-blk hydrates it, in front of the network backend.
    HydratingBackend* hydrating = nullptr;
    const auto* rc = att->network != nullptr ? _network.config(cfg.volume_id) : nullptr;
    if (rc != nullptr && rc->source.kind == proto::SourceKind::image) {
        auto opened = open_image(rc->source.store_id, rc->source.manifest_name);
        if (!opened) {
            return oar::Status::failed;
        }
        std::unique_ptr<HydrationTarget> target{
            static_cast<NetworkVolumeBackend*>(served.release())};
        auto h = HydratingBackend::create({.volume = std::move(target),
                                           .image = std::move(opened->image),
                                           .fetcher = opened->fetcher,
                                           .logical_block_size = rc->block_size,
                                           .hydrate_mib_per_s = rc->source.hydrate_mib_per_s,
                                           .max_background = _config.hydrate_max_background,
                                           .max_read_tries = HydratingParams{}.max_read_tries,
                                           .retry_backoff = HydratingParams{}.retry_backoff,
                                           .clock = {}});
        if (!h) {
            return oar::Status::failed;
        }
        hydrating = h->get();
        served = std::move(*h);
    }
    // Every network attachment can become a mirror migration's source.
    auto mirror = MirrorBackend::create(std::move(served), att->trim);
    if (!mirror) {
        return oar::Status::failed;
    }
    MirrorBackend* const mirror_ptr = mirror.get();
    served = std::move(mirror);
    // Requests wait on the network: let the rest of the ring go past them.
    auto f = VirtioBlkFunction::create(
        params(g, volume_serial(cfg.volume_id), _config.image_max_in_flight), s.transport->memory(),
        s.transport->interrupts(), std::move(served));
    if (!f) {
        return oar::Status::failed;
    }
    const auto st = serve_active(s, std::move(*f), cfg.volume_id, nullptr, hydrating);
    if (st == oar::Status::ok) {
        s.network = att->network;
        s.khold = att->khold;
        s.mirror = mirror_ptr;
        s.attachment_id = cfg.attachment_id;
        s.generation = cfg.generation;
        follow_mirror(s);  // attached mid-migration
    }
    return st;
}

auto BlkRole::follow_mirror(Slot& s) -> void {
    if (s.mirror == nullptr || !s.active || !_config.storage_tls) {
        return;
    }
    using B = proto::MirrorBackend;
    const MirrorEnd source{s.khold != nullptr ? B::khold : B::hold, s.volume};
    if (s.target.backend == B::none) {
        // A volume still hydrating from an image does not mirror: the
        // copier could not read what it has yet to fetch.
        if (s.hydrating != nullptr) {
            return;
        }
        const auto want = _network.mirror_target(source, s.attachment_id, s.generation);
        if (!want) {
            return;
        }
        auto att = _network.open_end(*want, s.attachment_id, s.generation, *_config.storage_tls,
                                     _config.initiator, _config.khold_initiator);
        if (!att) {
            return;  // tried again with the next config or layout
        }
        NetworkVolumeBackend* const network = att->network;
        KholdVolumeBackend* const khold = att->khold;
        if (!s.mirror->add_target(std::move(att->backend))) {
            return;
        }
        s.target = *want;
        s.target_network = network;
        s.target_khold = khold;
        report_mirroring(s);
        return;
    }
    switch (_network.mirror_outcome(source, s.target, s.attachment_id, s.generation)) {
        case MirrorOutcome::mirroring:
            // Said again on every config or layout followed: the
            // controller keeps it in memory only, and a new leader, which
            // sends every layout again, must hear it before the copy.
            report_mirroring(s);
            return;
        case MirrorOutcome::cut_over:
            s.mirror->cut_over();
            s.volume = s.target.volume_id;
            s.network = s.target_network;
            s.khold = s.target_khold;
            break;
        case MirrorOutcome::stop:
            s.mirror->drop_target();
            break;
    }
    s.target = {};
    s.target_network = nullptr;
    s.target_khold = nullptr;
}

auto BlkRole::report_mirroring(const Slot& s) -> void {
    _reports.queue(proto::AttachmentStatus{.attachment_id = s.attachment_id,
                                           .volume_id = s.target.volume_id,
                                           .generation = s.generation,
                                           .state = proto::AttachmentState::mirroring,
                                           .slot = 0,
                                           .in_flight = 0});
}

auto BlkRole::attached_volume(const Slot& s) -> AttachedVolume* {
    if (s.network != nullptr) {
        return s.network;
    }
    return s.khold;
}

auto BlkRole::follow_capacity(Slot& s, const AttachedVolume& v) -> bool {
    const std::uint64_t sectors = v.size_bytes() / oar::sector_size;
    return !s.active || v.fenced() || sectors <= s.active->geometry().capacity_sectors ||
           s.active->grow(sectors).has_value();
}

auto BlkRole::cert_request() -> std::expected<oar::CertAnswer, oar::Status> {
    if (_enrollment == nullptr) {
        return std::unexpected(oar::Status::unsupported);
    }
    return _enrollment->answer();
}

auto BlkRole::eject(const oar::Eject& request) -> std::expected<oar::EjectState, oar::Status> {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return std::unexpected(oar::Status::unknown_function);
    }
    if (!s->active) {
        // Nothing attached: nothing to release, and nothing to ask for.
        if (request.op == oar::EjectOp::request) {
            return std::unexpected(oar::Status::busy);
        }
        return oar::EjectState::none;
    }
    if (request.op == oar::EjectOp::request) {
        s->active->request_eject();
    } else if (request.op == oar::EjectOp::cancel) {
        s->active->cancel_eject();
    }
    switch (s->active->eject_state(_config.clock())) {
        case EjectState::none:
            return oar::EjectState::none;
        case EjectState::requested:
            return oar::EjectState::requested;
        case EjectState::released:
            return oar::EjectState::released;
    }
    return std::unexpected(oar::Status::failed);
}

auto BlkRole::role_certificate(std::span<const std::byte> chain) -> oar::Status {
    return _enrollment == nullptr ? oar::Status::unsupported : _enrollment->install(chain);
}

auto BlkRole::set_storage_tls(const tls::Config& config) -> void {
    _config.storage_tls = config;
    for (auto& s : _slots) {
        if (auto* v = attached_volume(s); v != nullptr) {
            v->set_tls(config);
        }
        if (s.target_network != nullptr) {
            s.target_network->set_tls(config);
        }
        if (s.target_khold != nullptr) {
            s.target_khold->set_tls(config);
        }
    }
    for (auto& [local, copy] : _copies) {
        copy.network->set_tls(config);
    }
}

auto BlkRole::replica_config(std::span<const std::byte> frame) -> oar::Status {
    auto c = _network.check_config(frame);
    if (!c) {
        return c.error();
    }
    // A live attachment follows the new epoch: a new primary, fencing, new
    // QoS limits, or a larger capacity, which the guest then sees through
    // a configuration-change interrupt (Requirement 10.3).
    if (Slot* s = slot_of_volume(c->volume_id); s != nullptr && s->network != nullptr) {
        if (!s->network->set_route(*c)) {
            return oar::Status::failed;
        }
        if (!follow_capacity(*s, *s->network)) {
            return oar::Status::failed;
        }
    }
    // A copy's network side follows it the same way.
    for (auto& [local, copy] : _copies) {
        if (copy.network_volume == c->volume_id && !copy.network->set_route(*c)) {
            return oar::Status::failed;
        }
    }
    // So does a mirror migration's hold target.
    for (auto& s : _slots) {
        if (s.target_network != nullptr && s.target.volume_id == c->volume_id &&
            !s.target_network->set_route(*c)) {
            return oar::Status::failed;
        }
    }
    _network.keep(std::move(*c));
    for (auto& s : _slots) {
        follow_mirror(s);
    }
    return oar::Status::ok;
}

auto BlkRole::volume_layout(std::span<const std::byte> frame) -> oar::Status {
    auto l = _network.check_layout(frame);
    if (!l) {
        return l.error();
    }
    // A live attachment follows the new epoch: new members or leaders'
    // candidates, fencing, QoS, or a larger capacity the guest then sees.
    if (Slot* s = slot_of_volume(l->volume_id); s != nullptr && s->khold != nullptr) {
        if (!s->khold->set_layout(*l)) {
            return oar::Status::failed;
        }
        if (!follow_capacity(*s, *s->khold)) {
            return oar::Status::failed;
        }
    }
    // A mirror migration's khold target follows its own layouts.
    for (auto& s : _slots) {
        if (s.target_khold != nullptr && s.target.volume_id == l->volume_id &&
            !s.target_khold->set_layout(*l)) {
            return oar::Status::failed;
        }
    }
    _network.keep(std::move(*l));
    for (auto& s : _slots) {
        follow_mirror(s);
    }
    return oar::Status::ok;
}

auto BlkRole::clean_function(const oar::CleanFunction& request) -> oar::Status {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return oar::Status::unknown_function;
    }
    if (request.action != helm::CleaningAction::drop_volume_key) {
        return oar::Status::wrong_type;
    }
    return close(*s) ? oar::Status::ok : oar::Status::failed;
}

auto BlkRole::deliver_key(const oar::DeliverKey& request) -> oar::Status {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return oar::Status::unknown_function;
    }
    if (!s->active || s->volume != request.volume_id) {
        return oar::Status::busy;
    }
    // Only an image volume, or a network volume hydrating from an
    // encrypted image, takes an image key.
    if (request.image_key && s->image == nullptr && s->hydrating == nullptr) {
        return oar::Status::failed;
    }
    // The span views helm's message, which OarEndpoint wipes after this
    // returns; the function copies it into its key slot now.
    auto ok = s->active->deliver_key(request.key);
    if (!ok) {
        return ok.error() == KeyError::occupied ? oar::Status::busy : oar::Status::failed;
    }
    // An image volume's backend re-encrypts image blocks under the same
    // (ephemeral) key, decrypting an encrypted image's under K_img first
    // (task 15). Both hold the key or neither does; the backend refuses a
    // K_img for a plain image and its absence for an encrypted one.
    std::optional<XtsKey> image_key;
    if (request.image_key) {
        image_key = *request.image_key;
    }
    if (s->image != nullptr && !s->image->load_keys(request.key, image_key)) {
        s->active->drop_key();
        s->image->drop_keys();
        return oar::Status::failed;
    }
    // A hydrating network volume encrypts image blocks under the volume
    // key the function holds (task 23), decrypting an encrypted image's
    // with K_img first; the same both-or-neither rule.
    if (s->hydrating != nullptr && !s->hydrating->load_keys(request.key, image_key)) {
        s->active->drop_key();
        s->hydrating->drop_keys();
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto BlkRole::drop_key(const oar::DropKey& request) -> oar::Status {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return oar::Status::unknown_function;
    }
    if (s->active) {
        if (s->volume != request.volume_id) {
            return oar::Status::busy;
        }
        s->active->drop_key();
        if (s->image != nullptr) {
            s->image->drop_keys();  // and the overlay with it
        }
        if (s->hydrating != nullptr) {
            s->hydrating->drop_keys();
        }
    }
    return oar::Status::ok;
}

auto BlkRole::map_update(std::span<const std::byte> /*frame*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto BlkRole::health() -> std::expected<oar::Health, oar::Status> {
    const auto up = std::chrono::duration_cast<std::chrono::seconds>(_config.clock() - _started);
    const auto secs = static_cast<std::uint64_t>(std::max<std::int64_t>(0, up.count()));
    return oar::Health{.state = oar::HealthState::ok,
                       .fault_code = 0,
                       .uptime_seconds = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                           secs, std::numeric_limits<std::uint32_t>::max()))};
}

auto BlkRole::poll() -> bool {
    bool more = false;
    for (auto& s : _slots) {
        if (s.active) {
            // The function itself, not pci().poll(): completions of requests
            // abandoned by a reset must run even while the driver is not live.
            more = s.active->poll() || more;
        }
        if (auto* v = attached_volume(s); v != nullptr) {
            _reports.faults(s.attachment_id, s.volume, s.generation, v->take_faults());
        }
        AttachedVolume* target = s.target_network;
        if (target == nullptr) {
            target = s.target_khold;
        }
        if (target != nullptr) {
            _reports.faults(s.attachment_id, s.target.volume_id, s.generation,
                            target->take_faults());
        }
    }
    for (auto& [local, copy] : _copies) {
        more = copy.copier->poll() || more;
    }
    return more;
}

auto BlkRole::hold_reports(const oar::ReportRequest& request)
    -> std::expected<oar::ReportChunk, oar::Status> {
    return _reports.serve(request);
}

auto BlkRole::wake_fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& s : _slots) {
        if (s.active && s.active->wake_fd() >= 0) {
            fds.push_back(s.active->wake_fd());
        }
    }
    for (const auto& [local, copy] : _copies) {
        fds.push_back(copy.copier->wake_fd());
    }
    return fds;
}

// ---- local <-> network conversion (block-volume task 23.2) ------------------

namespace {

auto copy_answer(const VolumeCopier* c) -> oar::CopyAnswer {
    if (c == nullptr) {
        return {};
    }
    oar::CopyAnswer a{.state = oar::CopyVolumeState::copying,
                      .failure = oar::CopyVolumeFailure::none,
                      .total_bytes = c->progress().total_bytes,
                      .done_bytes = c->progress().done_bytes,
                      .written_bytes = c->progress().written_bytes};
    switch (c->state()) {
        case CopyState::waiting_for_keys:
        case CopyState::copying:
        case CopyState::flushing:
            break;
        case CopyState::completed:
            a.state = oar::CopyVolumeState::completed;
            break;
        case CopyState::failed:
            a.state = oar::CopyVolumeState::failed;
            switch (c->failure()) {
                case CopyFailure::none:
                case CopyFailure::crypto:
                    a.failure = oar::CopyVolumeFailure::crypto;
                    break;
                case CopyFailure::source_io:
                    a.failure = oar::CopyVolumeFailure::source_io;
                    break;
                case CopyFailure::target_io:
                    a.failure = oar::CopyVolumeFailure::target_io;
                    break;
                case CopyFailure::not_hydrated:
                    a.failure = oar::CopyVolumeFailure::not_hydrated;
                    break;
                case CopyFailure::out_of_range:
                    a.failure = oar::CopyVolumeFailure::out_of_range;
                    break;
            }
            break;
    }
    return a;
}

}  // namespace

auto BlkRole::copying(std::uint64_t volume) const -> bool {
    return std::ranges::any_of(_copies, [volume](const auto& c) {
        return c.first == volume || c.second.network_volume == volume;
    });
}

auto BlkRole::copier(std::uint64_t local_volume) -> VolumeCopier* {
    const auto it = _copies.find(local_volume);
    return it == _copies.end() ? nullptr : it->second.copier.get();
}

auto BlkRole::copy_volume(const oar::CopyVolume& request)
    -> std::expected<oar::CopyAnswer, oar::Status> {
    const auto it = _copies.find(request.local_volume_id);
    const bool ours = it != _copies.end() && it->second.network_volume == request.network_volume_id;
    switch (request.op) {
        case oar::CopyOp::query:
            return copy_answer(ours ? it->second.copier.get() : nullptr);
        case oar::CopyOp::release: {
            if (!ours) {
                return oar::CopyAnswer{};
            }
            auto a = copy_answer(it->second.copier.get());
            _copies.erase(it);  // stops it if it still runs
            return a;
        }
        case oar::CopyOp::start:
            break;
    }
    if (const auto st = start_copy(request); st != oar::Status::ok) {
        return std::unexpected(st);
    }
    return copy_answer(_copies.at(request.local_volume_id).copier.get());
}

auto BlkRole::start_copy(const oar::CopyVolume& request) -> oar::Status {
    if (!_network.enabled()) {
        return oar::Status::unsupported;
    }
    if (!request.local_key || !request.network_key) {
        return oar::Status::bad_request;
    }
    const std::uint64_t local = request.local_volume_id;
    const std::uint64_t network = request.network_volume_id;
    if (copying(local) || copying(network) || slot_of_volume(local) != nullptr ||
        slot_of_volume(network) != nullptr) {
        return oar::Status::busy;
    }
    if (!_config.storage_tls) {
        return oar::Status::failed;  // not enrolled yet
    }
    const bool to_network = request.direction == oar::CopyDirection::to_network;
    // The network side: the attachment the request names, for this server.
    const auto* c = _network.config(network);
    if (c == nullptr) {
        return oar::Status::failed;
    }
    const auto& rc = *c;
    const auto* att = _network.attachment(rc, request.attachment_id, request.generation);
    if (att == nullptr || (to_network && (att->mode != proto::AttachMode::rw ||
                                          rc.source.kind != proto::SourceKind::none))) {
        return oar::Status::failed;
    }
    // The local side: a disk volume file of the same block size.
    auto file = FileBackend::open(volume_path(local));
    if (!file || (*file)->metadata().volume_id != local ||
        (*file)->metadata().logical_block_size != rc.block_size) {
        return oar::Status::failed;
    }
    auto initiator = _config.initiator;
    initiator.attachment_id = request.attachment_id;
    auto net =
        NetworkVolumeBackend::create({.initiator = initiator,
                                      .tls = *_config.storage_tls,
                                      .connect_timeout = NetworkVolumeConfig{}.connect_timeout,
                                      .write_timeout = NetworkVolumeConfig{}.write_timeout});
    if (!net || !(*net)->set_route(rc)) {
        return oar::Status::failed;
    }
    NetworkVolumeBackend* network_side = net->get();
    std::unique_ptr<BlockBackend> local_side = std::move(*file);
    std::unique_ptr<BlockBackend> remote = std::move(*net);
    auto copier =
        VolumeCopier::create({.source = to_network ? std::move(local_side) : std::move(remote),
                              .target = to_network ? std::move(remote) : std::move(local_side),
                              .logical_block_size = rc.block_size,
                              .region_bytes = CopyParams{}.region_bytes,
                              .max_in_flight = _config.copy_max_in_flight,
                              .mib_per_s = request.mib_per_s,
                              .max_tries = CopyParams{}.max_tries,
                              .retry_backoff = CopyParams{}.retry_backoff,
                              .clock = _config.clock});
    if (!copier) {
        return oar::Status::failed;
    }
    // The spans view helm's message, which OarEndpoint wipes after this
    // returns; the ciphers copy what they need now.
    const XtsKey local_key = *request.local_key;
    const XtsKey network_key = *request.network_key;
    if (!(*copier)->load_keys(to_network ? local_key : network_key,
                              to_network ? network_key : local_key)) {
        return oar::Status::failed;
    }
    _copies[local] =
        Copy{.network_volume = network, .network = network_side, .copier = std::move(*copier)};
    return oar::Status::ok;
}

// ---- volumes ---------------------------------------------------------------

auto BlkRole::create_volume(const oar::CreateVolume& request) -> oar::Status {
    VolumeMetadata m{.volume_id = request.volume_id,
                     .owner_vm = request.owner_vm,
                     .capacity_sectors = request.capacity_sectors,
                     .logical_block_size = request.block_size,
                     .wrapped_key = {request.wrapped_key.begin(), request.wrapped_key.end()},
                     .image = std::nullopt};
    // create() never overwrites: an existing volume file is refused.
    if (request.image_store == 0) {
        return FileBackend::create(volume_path(request.volume_id), m) ? oar::Status::ok
                                                                      : oar::Status::failed;
    }
    // An image volume names a store this role knows; whether the image is
    // there is checked when the volume is attached.
    if (_config.image_cache == nullptr || !_config.image_stores.contains(request.image_store)) {
        return oar::Status::unsupported;
    }
    m.image = ImageSource{.store_id = request.image_store, .name = request.image_name};
    return FileBackend::create_image_volume(volume_path(request.volume_id), m)
               ? oar::Status::ok
               : oar::Status::failed;
}

auto BlkRole::delete_volume(const oar::DeleteVolume& request) -> oar::Status {
    // helm crypto-erased the key first; a function still holding the volume
    // (its VM was destroyed and the function not yet cleaned) lets go now.
    if (Slot* s = slot_of_volume(request.volume_id); s != nullptr && !close(*s)) {
        return oar::Status::failed;
    }
    // A copy from or into it is over (the controller gave up on it).
    std::erase_if(_copies, [&](const auto& c) {
        return c.first == request.volume_id || c.second.network_volume == request.volume_id;
    });
    auto erased = FileBackend::erase(volume_path(request.volume_id));
    if (!erased && erased.error().error != FileError::not_found) {
        return oar::Status::failed;
    }
    // Already gone counts as done: a retried delete must not fail.
    return oar::Status::ok;
}

auto BlkRole::rewrap_volume(const oar::RewrapVolume& request) -> oar::Status {
    if (slot_of_volume(request.volume_id) != nullptr || copying(request.volume_id)) {
        return oar::Status::busy;
    }
    // An encrypted image volume's key is K_img (task 15); a plain image
    // volume has none, and rewrap_image_volume refuses it.
    const auto m = FileBackend::read_metadata(volume_path(request.volume_id));
    if (m && m->image) {
        return FileBackend::rewrap_image_volume(volume_path(request.volume_id), request.owner_vm,
                                                request.wrapped_key)
                   ? oar::Status::ok
                   : oar::Status::failed;
    }
    auto backend = FileBackend::open(volume_path(request.volume_id));
    if (!backend) {
        return oar::Status::failed;
    }
    return (*backend)->rewrap(request.owner_vm, request.wrapped_key) ? oar::Status::ok
                                                                     : oar::Status::failed;
}

}  // namespace ak::oar::blk
