// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/command_router.hpp"

#include <algorithm>
#include <array>
#include <ranges>
#include <utility>
#include <variant>

#include "common/wire.hpp"

namespace ak::helm {

namespace {

// The interface the controller named for an attachment, or none (an
// oar-blk then serves virtio-blk, as before the field).
auto guest_interface(const mailbox::AttachVolume& a) -> std::optional<proto::GuestBlockInterface> {
    if (a.interface == mailbox::volume_interface_none) {
        return std::nullopt;
    }
    return static_cast<proto::GuestBlockInterface>(a.interface);
}
static_assert(mailbox::volume_interface_virtio_blk ==
              std::to_underlying(proto::GuestBlockInterface::virtio_blk));
static_assert(mailbox::volume_interface_nvme ==
              std::to_underlying(proto::GuestBlockInterface::nvme));
static_assert(mailbox::volume_interface_nvme_tcp ==
              std::to_underlying(proto::GuestBlockInterface::nvme_tcp));
static_assert(mailbox::volume_interface_iscsi ==
              std::to_underlying(proto::GuestBlockInterface::iscsi));

// NVMe/TCP or iSCSI: the guest's own initiator, at a target function.
auto network_interface(const mailbox::AttachVolume& a) -> bool {
    return a.interface == mailbox::volume_interface_nvme_tcp ||
           a.interface == mailbox::volume_interface_iscsi;
}

constexpr std::size_t slot_type_offset = 0x06;

// The message type in a slot header, read without decoding the slot, so a
// malformed command's outcome can still name what it claimed to be.
auto slot_type(const proto::Slot& slot) noexcept -> std::uint16_t {
    wire::Reader r{std::span<const std::byte>{slot}.subspan(slot_type_offset)};
    return r.le16().value_or(0);
}

auto to_mailbox_slot(const proto::Slot& slot) noexcept -> mailbox::Slot {
    mailbox::Slot out{};
    std::ranges::copy(slot, out.begin());
    return out;
}

// A copy_volume query or release: it names the pair and carries no keys.
auto copy_request(oar::CopyOp op, VolumeId local, VolumeId network) -> oar::CopyVolume {
    return {.op = op,
            .direction = oar::CopyDirection::to_network,
            .mib_per_s = 0,
            .local_volume_id = local,
            .network_volume_id = network,
            .attachment_id = 0,
            .generation = 0,
            .local_key = std::nullopt,
            .network_key = std::nullopt};
}

auto link_status(const LinkError& e) noexcept -> mailbox::Status {
    switch (e.code) {
        case LinkErrc::timed_out:
            return mailbox::Status::timed_out;
        case LinkErrc::refused:
            switch (e.status) {
                case oar::Status::unknown_function:
                case oar::Status::wrong_type:
                    return mailbox::Status::unknown_device;
                case oar::Status::busy:
                    return mailbox::Status::conflict;
                case oar::Status::unsupported:
                    return mailbox::Status::unsupported;
                default:
                    return mailbox::Status::internal_error;
            }
        default:
            return mailbox::Status::internal_error;
    }
}

auto succeeded(mailbox::Status s) noexcept -> bool {
    return s == mailbox::Status::ok || s == mailbox::Status::accepted;
}

auto to_proto(FunctionType t) noexcept -> proto::FunctionType {
    return static_cast<proto::FunctionType>(t);
}

auto to_proto(FunctionState s) noexcept -> proto::FunctionState {
    return static_cast<proto::FunctionState>(s);
}

auto function_id(const mailbox::DeviceRef& d) noexcept -> FunctionId {
    return make_function_id(d.slot, d.function);
}

auto command_code(mailbox::Type t) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>(t);
}

auto status_code(mailbox::Status s) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>(s);
}

// 512-byte sectors in a CREATE_VOLUME size (1 GiB = 2^21 sectors).
constexpr unsigned gib_sector_shift = 21;

}  // namespace

// ---- OarLinkPort -----------------------------------------------------------

auto OarLinkPort::prepare_function(const oar::PrepareFunction& request)
    -> std::expected<void, LinkError> {
    return _link->prepare_function(request);
}

auto OarLinkPort::clean_function(const oar::CleanFunction& request)
    -> std::expected<void, LinkError> {
    return _link->clean_function(request);
}

auto OarLinkPort::replica_config(std::span<const std::byte> frame)
    -> std::expected<void, LinkError> {
    return _link->replica_config(frame);
}

auto OarLinkPort::target_access(const oar::TargetAccess& access) -> std::expected<void, LinkError> {
    return _link->target_access(access);
}

auto OarLinkPort::eject(const oar::Eject& request) -> std::expected<oar::EjectState, LinkError> {
    return _link->eject(request);
}

auto OarLinkPort::copy_volume(const oar::CopyVolume& request, std::optional<ScopedKey> local_key,
                              std::optional<ScopedKey> network_key)
    -> std::expected<oar::CopyAnswer, LinkError> {
    return _link->copy_volume(request, std::move(local_key), std::move(network_key));
}

auto OarLinkPort::group_policy(std::span<const std::byte> frame) -> std::expected<void, LinkError> {
    return _link->group_policy(frame);
}

auto OarLinkPort::edge_mapping(std::span<const std::byte> frame) -> std::expected<void, LinkError> {
    return _link->edge_mapping(frame);
}

auto OarLinkPort::edge_status() -> std::expected<oar::EdgeStatus, LinkError> {
    return _link->edge_status();
}

auto OarLinkPort::edge_usage() -> std::expected<std::vector<proto::EdgeUsageEntry>, LinkError> {
    return _link->edge_usage();
}

auto OarLinkPort::nat_usage() -> std::expected<proto::NatUsage, LinkError> {
    return _link->nat_usage();
}

auto OarLinkPort::stream_status() -> std::expected<proto::StreamStatus, LinkError> {
    return _link->stream_status();
}

auto OarLinkPort::group_usage() -> std::expected<std::vector<oar::UsageEntry>, LinkError> {
    return _link->group_usage();
}

auto OarLinkPort::group_members(std::span<const std::byte> frame)
    -> std::expected<void, LinkError> {
    return _link->group_members(frame);
}

auto OarLinkPort::group_membership(std::optional<std::uint32_t> since)
    -> std::expected<std::optional<OarLink::Memberships>, LinkError> {
    return _link->group_membership(since);
}

auto OarLinkPort::deliver_key(oar::FunctionNumber fn, VolumeId volume, ScopedKey key,
                              std::optional<ScopedKey> image_key)
    -> std::expected<void, LinkError> {
    return _link->deliver_key(fn, volume, std::move(key), std::move(image_key));
}

auto OarLinkPort::drop_key(const oar::DropKey& request) -> std::expected<void, LinkError> {
    return _link->drop_key(request);
}

auto OarLinkPort::create_volume(const oar::CreateVolume& request)
    -> std::expected<void, LinkError> {
    return _link->create_volume(request);
}

auto OarLinkPort::delete_volume(const oar::DeleteVolume& request)
    -> std::expected<void, LinkError> {
    return _link->delete_volume(request);
}

auto OarLinkPort::rewrap_volume(const oar::RewrapVolume& request)
    -> std::expected<void, LinkError> {
    return _link->rewrap_volume(request);
}

// ---- CommandRouter ---------------------------------------------------------

CommandRouter::CommandRouter(RouterConfig config, DevicePool& pool, KeyStore& keys, HostPort& host,
                             ReportSink& reports, AuditLog& audit)
    : _config{std::move(config)},
      _pool{&pool},
      _keys{&keys},
      _host{&host},
      _reports{&reports},
      _audit{&audit},
      _last_seq{_config.last_seq} {
    if (!_config.clock) {
        _config.clock = [] { return Clock::now(); };
    }
}

auto CommandRouter::now() const -> Clock::time_point {
    return _config.clock();
}

auto CommandRouter::audit(const AuditRecord& record) -> bool {
    if (!_audit->append(record)) {
        ++_stats.audit_failures;
        return false;
    }
    return true;
}

auto CommandRouter::port_for(std::uint8_t slot) -> OarPort* {
    const auto it = _ports.find(slot);
    return it == _ports.end() ? nullptr : it->second;
}

auto CommandRouter::storage_slot() const -> std::optional<std::uint8_t> {
    for (const auto& [slot, role] : _roles) {
        if (role == oar::Role::blk && _ports.contains(slot)) {
            return slot;
        }
    }
    return std::nullopt;
}

// ---- slots -----------------------------------------------------------------

auto CommandRouter::add_slot(std::uint8_t slot, OarPort& port, const oar::Inventory& inventory,
                             std::span<const oar::HeldFunction> held) -> void {
    _ports[slot] = &port;
    _roles[slot] = inventory.role;
    for (const auto& entry : inventory.functions) {
        const auto id = make_function_id(slot, entry.fn);
        const auto h = std::ranges::find(held, entry.fn, &oar::HeldFunction::fn);
        if (h != held.end() && h->type == entry.type && !_pool->find(id) &&
            _pool->adopt(id, entry.type, h->vm_id)) {
            // A guest still runs on it: helm restarted, the role did not.
            ++_stats.functions_adopted;
            if (!_vms.contains(h->vm_id)) {
                _vms[h->vm_id] = Vm{};  // its size comes with the census
                _unconfirmed.insert(h->vm_id);
            }
            if (_unconfirmed.contains(h->vm_id)) {
                _census_needed = true;
            }
            continue;
        }
        // A function already known (the slot came back after a power
        // cycle) keeps its state; slot_power_cycled handles it.
        if (_pool->add(id, entry.type)) {
            start_cleaning(id);
        }
    }
    if (_census_needed) {
        pump();  // the census, before any command reaches an adopted VM
    }
}

namespace {

// hull sizes a VM's memory in 1 GiB pages.
constexpr std::uint32_t hugepage_mib = 1024;

}  // namespace

auto CommandRouter::census_step() -> bool {
    if (!_census_needed && !_census) {
        return false;
    }
    if (!_census) {
        _census_needed = false;
        _census = Census{};
    }
    if (_census->posted) {
        return false;
    }
    const auto seq = post_helm_command(mailbox::VmCensus{.from_vm = _census->from});
    if (!seq) {
        on_census_response(mailbox::Status::internal_error, {});
        return true;
    }
    _census->posted = true;
    _in_flight = InFlight{.seq = *seq,
                          .body = mailbox::VmCensus{.from_vm = _census->from},
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
    return true;
}

auto CommandRouter::on_census_response(mailbox::Status status, std::span<const std::byte> payload)
    -> void {
    if (!_census) {
        return;
    }
    std::optional<mailbox::VmCensusPage> page;
    if (status == mailbox::Status::ok) {
        if (auto p = mailbox::decode_vm_census_page(payload, _census->from)) {
            page = std::move(*p);
        }
    }
    if (!page) {
        // hull is not up (a timeout), predates the census (unsupported) or
        // answered nonsense: the adopted VMs stay as they are, and the
        // census runs again when hull's agent says it came up.
        ++_stats.census_failures;
        _census.reset();
        return;
    }
    _census->seen.insert(_census->seen.end(), page->vms.begin(), page->vms.end());
    if (page->more) {
        _census->from = page->vms.back().vm_id + 1;
        _census->posted = false;
        return;
    }
    ++_stats.censuses;
    auto running = std::move(_census->seen);
    _census.reset();
    end_census(running);
}

auto CommandRouter::end_census(const std::vector<mailbox::CensusVm>& running) -> void {
    for (const auto& vm : running) {
        if (_unconfirmed.erase(vm.vm_id) != 0) {
            _vms[vm.vm_id] = Vm{.vcpus = vm.vcpus, .memory_mib = vm.hugepages * hugepage_mib};
            ++_stats.vms_adopted;
        }
    }
    // hull runs none of the rest: each died, or the host was reset, while
    // helm was down. Forgotten as host_reset forgets a VM.
    const std::vector<VmId> gone{_unconfirmed.begin(), _unconfirmed.end()};
    _unconfirmed.clear();
    for (const auto vm : gone) {
        const auto held = _pool->held_by(vm);
        commit(0, mailbox::DestroyVm{.vm_id = vm, .persist_volumes = true}, Undo{});
        for (const auto id : held) {
            _deadlines.erase(id);
            if (pool_event(id, PoolEvent::device_released)) {
                start_cleaning(id);
            }
        }
        ++_stats.vms_gone;
        _reports->report(proto::VmExitedReport{
            .vm_id = vm, .exit_status = 0, .reason = proto::ExitReason::vmm_failure});
    }
}

auto CommandRouter::slot_power_cycled(std::uint8_t slot) -> void {
    for (const auto& info : _pool->all()) {
        if (slot_of(info.id) == slot && info.state == FunctionState::faulted &&
            pool_event(info.id, PoolEvent::power_cycle_done)) {
            start_cleaning(info.id);
        }
    }
}

auto CommandRouter::replay_attachments(std::uint8_t slot) -> void {
    auto* port = port_for(slot);
    for (const auto& entry : _attached) {
        const VolumeId volume = entry.first;
        const auto& a = entry.second.command;
        const auto info = _pool->find(entry.second.function);
        if (a.device.slot != slot || !info || info->state != FunctionState::assigned ||
            info->owner != a.vm_id) {
            continue;
        }
        const auto lost = [this, slot, volume] {
            ++_stats.attachments_lost;
            _reports->report(proto::HostFaultReport{
                .code = proto::FaultCode::device_lost, .slot = slot, .detail = volume});
        };
        const bool virtio_on_storage_vm =
            _storage_vm_slots.contains(slot) &&
            oar::BlkConfig{.interface = guest_interface(a)}.guest_interface() ==
                proto::GuestBlockInterface::virtio_blk;
        if (port == nullptr || is_image_volume(volume) || virtio_on_storage_vm) {
            lost();
            continue;
        }
        oar::BlkConfig config{.volume_id = volume, .interface = guest_interface(a)};
        const auto net = _network.find(volume);
        if (net != _network.end() && net->second.attached_by == a.vm_id) {
            config.attachment_id = net->second.attachment;
            config.generation = net->second.generation;
        }
        if (!port->prepare_function({.fn = a.device.function,
                                     .type = FunctionType::blk_fn,
                                     .vm_id = a.vm_id,
                                     .config = config})) {
            lost();
            continue;
        }
        // A target function's guest logs in again with the logins it has.
        if (const auto& target = entry.second.target;
            target && !port->target_access(target->access(a.device.function))) {
            lost();
            continue;
        }
        const auto failures = _stats.key_delivery_failures;
        deliver_volume_key(0, a);  // reports its own failure
        if (_stats.key_delivery_failures == failures) {
            ++_stats.attachments_replayed;
        }
    }
}

// ---- envelopes -------------------------------------------------------------

auto CommandRouter::on_envelope(const proto::Envelope& envelope) -> void {
    const auto seq = proto::slot_seq(envelope.slot);
    const auto type = static_cast<mailbox::Type>(slot_type(envelope.slot));

    if (seq <= _last_seq) {
        if (const auto it = _history.find(seq); it != _history.end()) {
            ++_stats.duplicates;
            _reports->report(it->second);
            return;
        }
        const bool pending = (_in_flight && _in_flight->seq == seq) ||
                             std::ranges::any_of(_queue, [seq](const proto::Envelope& e) {
                                 return proto::slot_seq(e.slot) == seq;
                             });
        if (pending) {
            ++_stats.duplicates;
            return;
        }
        // Not recorded in the history: the sequence number belongs to some
        // other (older) command.
        ++_stats.refused;
        audit(AuditRecord::of(AuditEvent::command_refused)
                  .with_seq(seq)
                  .with_command(command_code(type))
                  .with_status(status_code(mailbox::Status::stale_sequence)));
        _reports->report(Outcome{.in_reply_to = seq,
                                 .command = command_code(type),
                                 .status = proto::CommandStatus::stale_sequence,
                                 .payload = {}});
        return;
    }
    if (_queue.size() >= _config.max_queued) {
        // Not accepted: the controller may send this sequence number again.
        ++_stats.refused;
        audit(AuditRecord::of(AuditEvent::command_refused)
                  .with_seq(seq)
                  .with_command(command_code(type))
                  .with_status(status_code(mailbox::Status::insufficient_resources)));
        _reports->report(Outcome{.in_reply_to = seq,
                                 .command = command_code(type),
                                 .status = proto::CommandStatus::insufficient_resources,
                                 .payload = {}});
        return;
    }
    _last_seq = seq;
    _queue.push_back(envelope);
    audit(AuditRecord::of(AuditEvent::command_received)
              .with_seq(seq)
              .with_command(command_code(type)));
    pump();
}

auto CommandRouter::relay_host_power(std::span<const std::byte> frame, PowerRelayDone done)
    -> bool {
    if (_power_relay || frame.size() != mailbox::host_power_body_len) {
        return false;
    }
    PowerRelay r{.body = {}, .done = std::move(done), .posted = false};
    std::ranges::copy(frame, r.body.frame.begin());
    _power_relay = std::move(r);
    pump();
    return true;
}

auto CommandRouter::power_relay_step() -> bool {
    if (!_power_relay || _power_relay->posted) {
        return false;
    }
    const auto seq = post_helm_command(_power_relay->body);
    if (!seq) {
        on_power_response(mailbox::Status::internal_error);
        return true;
    }
    _power_relay->posted = true;
    _in_flight = InFlight{.seq = *seq,
                          .body = _power_relay->body,
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
    return true;
}

auto CommandRouter::on_power_response(mailbox::Status status) -> void {
    if (!_power_relay) {
        return;
    }
    auto done = std::move(_power_relay->done);
    _power_relay.reset();
    if (done) {
        done(status);
    }
}

auto CommandRouter::relay_helm_disk_boot(const mailbox::HelmDiskBoot& request, DiskBootDone done)
    -> void {
    _disk_boot.push_back({.body = request, .done = std::move(done), .posted = false});
    pump();
}

auto CommandRouter::disk_boot_step() -> bool {
    if (_disk_boot.empty() || _disk_boot.front().posted) {
        return false;
    }
    auto& front = _disk_boot.front();
    const auto seq = post_helm_command(front.body);
    if (!seq) {
        on_disk_boot_response(mailbox::Status::internal_error, {});
        return true;
    }
    front.posted = true;
    _in_flight = InFlight{.seq = *seq,
                          .body = front.body,
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
    return true;
}

auto CommandRouter::on_disk_boot_response(mailbox::Status status,
                                          std::span<const std::byte> payload) -> void {
    if (_disk_boot.empty()) {
        return;
    }
    auto done = std::move(_disk_boot.front().done);
    _disk_boot.pop_front();
    std::optional<mailbox::HelmDiskBootState> state;
    if (status == mailbox::Status::ok) {
        if (auto s = mailbox::decode_helm_disk_boot_state(payload)) {
            state = *s;
        } else {
            status = mailbox::Status::malformed;  // hull's answer, not the request
        }
    }
    if (done) {
        done(status, state);
    }
}

auto CommandRouter::iscsi_boot_step() -> bool {
    if (_iscsi_boot.empty() || _iscsi_boot.front().posted) {
        return false;
    }
    auto& front = _iscsi_boot.front();
    const auto seq = post_helm_command(front.body);
    if (!seq) {
        on_iscsi_boot_response(mailbox::Status::internal_error);
        return true;
    }
    front.posted = true;
    _in_flight = InFlight{.seq = *seq,
                          .body = mailbox::IScsiBoot{.vm_id = front.body.vm_id,
                                                     .volume_id = front.body.volume_id,
                                                     .secret = {},
                                                     .peer_secret = {}},
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
    return true;
}

auto CommandRouter::on_iscsi_boot_response(mailbox::Status status) -> void {
    if (_iscsi_boot.empty()) {
        return;
    }
    auto& front = _iscsi_boot.front().body;
    if (status == mailbox::Status::ok) {
        ++_stats.iscsi_boots;
    } else if (status == mailbox::Status::conflict) {
        ++_stats.iscsi_not_boot;  // a data volume: the guest logs in itself
    } else {
        ++_stats.iscsi_boot_failures;
    }
    std::ranges::fill(front.secret, '\0');
    std::ranges::fill(front.peer_secret, '\0');
    _iscsi_boot.pop_front();
}

auto CommandRouter::relay_helm_handover(const mailbox::HelmHandover& request, HandoverDone done)
    -> void {
    _relays.push_back({.body = request, .done = std::move(done), .posted = false});
    pump();
}

auto CommandRouter::relay_helm_group(std::span<const std::byte> frame, HandoverDone done) -> bool {
    if (frame.size() != mailbox::helm_group_body_len) {
        return false;
    }
    mailbox::HelmGroupRelay body;
    std::ranges::copy(frame, body.frame.begin());
    _relays.push_back({.body = body, .done = std::move(done), .posted = false});
    pump();
    return true;
}

auto CommandRouter::relay_step() -> bool {
    if (_relays.empty() || _relays.front().posted) {
        return false;
    }
    auto& front = _relays.front();
    const auto seq = post_helm_command(front.body);
    if (!seq) {
        on_relay_response(mailbox::Status::internal_error);
        return true;
    }
    front.posted = true;
    _in_flight = InFlight{.seq = *seq,
                          .body = front.body,
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
    return true;
}

auto CommandRouter::on_relay_response(mailbox::Status status) -> void {
    if (_relays.empty()) {
        return;
    }
    auto done = std::move(_relays.front().done);
    _relays.pop_front();
    if (done) {
        done(status);
    }
}

auto CommandRouter::pump() -> void {
    while (!_in_flight && !_waiting) {
        // A power order goes first: nothing queued behind it would
        // outlive it.
        if (power_relay_step()) {
            continue;
        }
        if (disk_boot_step()) {
            continue;
        }
        // Right after the attachment it belongs to, so the VM boots as soon
        // as it can.
        if (iscsi_boot_step()) {
            continue;
        }
        if (relay_step()) {
            continue;
        }
        // Before any command: what an adopted VM's command finds is
        // what hull says runs.
        if (census_step()) {
            continue;
        }
        if (cell_key_step()) {
            continue;
        }
        if (_standing) {
            if (!_standing->round_done) {
                // Envelopes wait for the first round (cold-start 4.4).
                if (!standing_step()) {
                    return;
                }
                continue;
            }
            if (!_queue.empty()) {
                abandon_standing();
            } else if (standing_retry(now())) {
                continue;
            } else {
                return;
            }
        }
        if (_queue.empty()) {
            return;
        }
        const auto envelope = _queue.front();
        _queue.pop_front();
        dispatch(envelope);
    }
}

// ---- cell keys -------------------------------------------------------------

auto CommandRouter::set_cell_keys(std::vector<std::vector<std::byte>> frames) -> void {
    _cell_keys = std::move(frames);
    // Forget superseded frames, so the set stays as small as the kept one.
    std::erase_if(_cell_keys_held, [this](const std::vector<std::byte>& held) {
        return std::ranges::find(_cell_keys, held) == _cell_keys.end();
    });
    queue_cell_keys();
    pump();
}

auto CommandRouter::queue_cell_keys() -> void {
    _cell_keys_pending.clear();
    for (const auto& frame : _cell_keys) {
        if (!_cell_keys_held.contains(frame) &&
            (!_cell_key_transfer || _cell_key_transfer->frame != frame)) {
            _cell_keys_pending.push_back(frame);
        }
    }
}

auto CommandRouter::cell_key_step() -> bool {
    if (!_cell_key_transfer) {
        if (_cell_keys_pending.empty()) {
            return false;
        }
        _cell_key_transfer =
            CellKeyTransfer{.frame = std::move(_cell_keys_pending.front()), .sent = 0};
        _cell_keys_pending.pop_front();
    }
    auto& t = *_cell_key_transfer;
    const auto n = std::min(t.frame.size() - t.sent, mailbox::max_standing_chunk);
    mailbox::CellKeyChunk chunk{.total = static_cast<std::uint32_t>(t.frame.size()),
                                .offset = static_cast<std::uint32_t>(t.sent),
                                .len = static_cast<std::uint16_t>(n),
                                .bytes = {}};
    std::copy_n(t.frame.begin() + static_cast<std::ptrdiff_t>(t.sent), n, chunk.bytes.begin());
    const auto seq = post_helm_command(chunk);
    if (!seq) {
        ++_stats.cell_keys_refused;
        _cell_key_transfer.reset();
        return true;
    }
    _in_flight = InFlight{.seq = *seq,
                          .body = chunk,
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
    return true;
}

auto CommandRouter::on_cell_key_response(const InFlight& done, mailbox::Status status) -> void {
    const auto& chunk = std::get<mailbox::CellKeyChunk>(done.body);
    if (!_cell_key_transfer) {
        return;  // hull restarted mid-transfer: the frame is queued again
    }
    if (!succeeded(status)) {
        ++_stats.cell_keys_refused;
        _cell_key_transfer.reset();
        return;
    }
    _cell_key_transfer->sent = chunk.offset + chunk.len;
    if (_cell_key_transfer->sent == _cell_key_transfer->frame.size()) {
        ++_stats.cell_keys_installed;
        _cell_keys_held.insert(std::move(_cell_key_transfer->frame));
        _cell_key_transfer.reset();
    }
}

// ---- standing starts -------------------------------------------------------

auto CommandRouter::expect_standing(std::span<const std::byte> frame, const proto::StandingSet& set,
                                    StandingRoundDone done) -> void {
    if (set.instances.empty()) {
        return;  // an empty set unpins everything: nothing to start
    }
    Standing s{.frame = {frame.begin(), frame.end()},
               .set = set,
               .done = std::move(done),
               .ready_deadline = now() + _config.standing_ready_timeout,
               .ready = false,
               .sent = 0,
               .next_first = 0,
               .round_done = false,
               .entries = {}};
    s.entries.reserve(set.instances.size());
    for (const auto& in : set.instances) {
        s.entries.push_back({.vm_id = in.vm_id,
                             .attempts = 0,
                             .last = mailbox::Status::timed_out,
                             .started = false,
                             .given_up = false,
                             .next_try = {},
                             .backoff = _config.standing_retry_min});
    }
    _standing = std::move(s);
}

auto CommandRouter::post_helm_command(const mailbox::Body& body) -> std::optional<std::uint64_t> {
    const auto bytes = mailbox::encode_body(body);
    const auto seq = ++_helm_seq;
    const auto slot = mailbox::encode({.type = mailbox::type_of(body),
                                       .seq = seq,
                                       .body_len = static_cast<std::uint16_t>(bytes.size()),
                                       .key_id = mailbox::no_key_id,
                                       .server_id = _config.server_id},
                                      bytes, std::array<std::byte, mailbox::signature_size>{});
    if (!slot || !_host->post_command(*slot)) {
        return std::nullopt;
    }
    return seq;
}

auto CommandRouter::standing_step() -> bool {
    auto& s = *_standing;
    if (!s.ready) {
        return false;  // hull has not said it is up; poll() watches the deadline
    }
    if (s.sent < s.frame.size()) {
        const auto n = std::min(s.frame.size() - s.sent, mailbox::max_standing_chunk);
        mailbox::StandingChunk chunk{.total = static_cast<std::uint32_t>(s.frame.size()),
                                     .offset = static_cast<std::uint32_t>(s.sent),
                                     .len = static_cast<std::uint16_t>(n),
                                     .bytes = {}};
        std::copy_n(s.frame.begin() + static_cast<std::ptrdiff_t>(s.sent), n, chunk.bytes.begin());
        const auto seq = post_helm_command(chunk);
        if (!seq) {
            end_standing_round(mailbox::Status::internal_error);
            return true;
        }
        _in_flight = InFlight{.seq = *seq,
                              .body = chunk,
                              .undo = {},
                              .deadline = now() + _config.command_timeout,
                              .standing_entry = std::nullopt,
                              .steps = {}};
        return true;
    }
    if (s.next_first < s.entries.size()) {
        attempt_standing(s.next_first++);
        return true;
    }
    finish_standing_round();
    return true;
}

auto CommandRouter::standing_retry(Clock::time_point t) -> bool {
    auto& entries = _standing->entries;
    const auto due = std::ranges::find_if(entries, [t](const StandingEntry& e) {
        return !e.started && !e.given_up && e.next_try <= t;
    });
    if (due != entries.end()) {
        attempt_standing(static_cast<std::size_t>(due - entries.begin()));
        return true;
    }
    if (std::ranges::all_of(entries,
                            [](const StandingEntry& e) { return e.started || e.given_up; })) {
        _standing.reset();  // nothing left to retry
    }
    return false;
}

auto CommandRouter::attempt_standing(std::size_t entry) -> void {
    auto& s = *_standing;
    auto& e = s.entries[entry];
    const auto& in = s.set.instances[entry];
    ++e.attempts;
    const auto seq = _helm_seq + 1;  // the STANDING_START's, for the audit trail

    std::vector<std::pair<mailbox::Body, Undo>> steps;
    auto undo_all = [&] {
        for (auto& step : std::views::reverse(steps)) {
            compensate(seq, step.second);
        }
    };
    for (const auto& c : in.commands) {
        // As hull will decode it: the command's body in a message of its type.
        mailbox::Message msg{};
        msg.header = {.type = static_cast<mailbox::Type>(std::to_underlying(c.type)),
                      .seq = 0,
                      .body_len = static_cast<std::uint16_t>(c.body.size()),
                      .key_id = s.set.key_id,
                      .server_id = s.set.server_id};
        std::ranges::copy(c.body, msg.body.begin());
        auto body = mailbox::decode_body(msg);
        if (!body) {
            undo_all();
            standing_failed(entry, mailbox::Status::malformed);
            return;
        }
        Undo undo;
        if (auto ok = prepare(seq, *body, undo); !ok) {
            compensate(seq, undo);
            undo_all();
            standing_failed(entry, ok.error());
            return;
        }
        steps.emplace_back(std::move(*body), undo);
    }
    const mailbox::StandingStart start{.generation = s.set.generation,
                                       .index = static_cast<std::uint16_t>(entry)};
    if (!audit(AuditRecord::of(AuditEvent::command_relayed)
                   .with_seq(seq)
                   .with_command(command_code(mailbox::Type::standing_start))
                   .with_vm(e.vm_id))) {
        undo_all();
        standing_failed(entry, mailbox::Status::internal_error);
        return;
    }
    const auto posted = post_helm_command(start);
    if (!posted) {
        undo_all();
        standing_failed(entry, mailbox::Status::internal_error);
        return;
    }
    _in_flight = InFlight{.seq = *posted,
                          .body = start,
                          .undo = {},
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = entry,
                          .steps = std::move(steps)};
}

auto CommandRouter::standing_failed(std::size_t entry, mailbox::Status status) -> void {
    auto& e = _standing->entries[entry];
    ++_stats.standing_failed;
    e.last = status;
    e.next_try = now() + e.backoff;
    e.backoff = std::min(e.backoff * 2, _config.standing_retry_max);
}

auto CommandRouter::end_standing_round(mailbox::Status status) -> void {
    for (auto& e : _standing->entries) {
        if (!e.started && !e.given_up) {
            e.given_up = true;
            if (e.attempts == 0) {
                e.last = status;
            }
        }
    }
    _standing->next_first = _standing->entries.size();
    finish_standing_round();
}

auto CommandRouter::finish_standing_round() -> void {
    auto& s = *_standing;
    if (s.round_done) {
        return;
    }
    s.round_done = true;
    std::vector<StandingAttempt> results;
    results.reserve(s.entries.size());
    for (const auto& e : s.entries) {
        results.push_back({.vm_id = e.vm_id,
                           .status = e.started ? mailbox::Status::ok : e.last,
                           .attempts = e.attempts});
    }
    if (s.done) {
        s.done(results);
    }
}

auto CommandRouter::on_standing_response(InFlight done, mailbox::Status status) -> void {
    if (!_standing) {
        return;
    }
    if (const auto* chunk = std::get_if<mailbox::StandingChunk>(&done.body)) {
        if (succeeded(status)) {
            _standing->sent = chunk->offset + chunk->len;
        } else {
            end_standing_round(status);  // hull refused the set, or never answered
        }
        return;
    }
    const auto entry = *done.standing_entry;
    auto& e = _standing->entries[entry];
    audit(AuditRecord::of(AuditEvent::command_outcome)
              .with_seq(done.seq)
              .with_command(command_code(mailbox::Type::standing_start))
              .with_status(status_code(status))
              .with_vm(e.vm_id));
    if (succeeded(status)) {
        for (const auto& [body, undo] : done.steps) {
            commit(done.seq, body, undo);
        }
        e.started = true;
        e.last = mailbox::Status::ok;
        ++_stats.standing_started;
    } else if (status == mailbox::Status::timed_out) {
        // hull may have started it: keep what was reserved, as for a
        // timed-out command, and never start it twice.
        e.last = status;
        e.given_up = true;
        ++_stats.standing_failed;
    } else {
        for (auto it = done.steps.rbegin(); it != done.steps.rend(); ++it) {
            compensate(done.seq, it->second);
        }
        standing_failed(entry, status);
    }
}

auto CommandRouter::abandon_standing() -> void {
    for (const auto& e : _standing->entries) {
        if (!e.started && !e.given_up) {
            ++_stats.standing_abandoned;
        }
    }
    _standing.reset();
}

auto CommandRouter::dispatch(const proto::Envelope& envelope) -> void {
    const auto seq = proto::slot_seq(envelope.slot);
    const auto claimed = static_cast<mailbox::Type>(slot_type(envelope.slot));
    const auto slot = to_mailbox_slot(envelope.slot);

    const auto msg = mailbox::decode(slot);
    if (!msg || !mailbox::is_command(msg->header.type)) {
        refuse(seq, claimed, mailbox::Status::malformed);
        return;
    }
    const auto body = mailbox::decode_body(*msg);
    if (!body) {
        refuse(seq, claimed,
               body.error() == mailbox::BodyError::reserved_type ? mailbox::Status::unsupported
                                                                 : mailbox::Status::malformed);
        return;
    }

    Undo undo;
    if (auto ok = prepare(seq, *body, undo); !ok) {
        compensate(seq, undo);
        refuse(seq, claimed, ok.error());
        return;
    }
    if (const auto* d = std::get_if<mailbox::DetachVolume>(&*body);
        d != nullptr && d->policy == mailbox::DetachPolicy::wait) {
        start_wait(seq, slot, *d);  // prepare reserved nothing: no undo
        return;
    }
    if (const auto* w = std::get_if<mailbox::WithdrawDetach>(&*body)) {
        withdraw(seq, *w);  // helm's alone: never relayed
        return;
    }
    relay(seq, slot, *body, undo);
}

auto CommandRouter::relay(std::uint64_t seq, const mailbox::Slot& slot, const mailbox::Body& body,
                          Undo undo) -> void {
    const auto type = mailbox::type_of(body);
    // The relay record comes first; if it cannot be written the command is
    // not relayed.
    if (!audit(AuditRecord::of(AuditEvent::command_relayed)
                   .with_seq(seq)
                   .with_command(command_code(type)))) {
        compensate(seq, undo);
        refuse(seq, type, mailbox::Status::internal_error);
        return;
    }
    if (_config.sequence_recorder != nullptr && !_config.sequence_recorder->record(seq)) {
        ++_stats.sequence_record_failures;
        compensate(seq, undo);
        refuse(seq, type, mailbox::Status::internal_error);
        return;
    }
    if (!_host->post_command(slot)) {
        compensate(seq, undo);
        refuse(seq, type, mailbox::Status::internal_error);
        return;
    }
    ++_stats.relayed;
    _in_flight = InFlight{.seq = seq,
                          .body = body,
                          .undo = undo,
                          .deadline = now() + _config.command_timeout,
                          .standing_entry = std::nullopt,
                          .steps = {}};
}

// ---- cooperative detach ----------------------------------------------------

auto CommandRouter::start_wait(std::uint64_t seq, const mailbox::Slot& slot,
                               const mailbox::DetachVolume& detach) -> void {
    const auto id = function_id(detach.device);
    auto* port = port_for(detach.device.slot);
    if (port == nullptr) {
        refuse(seq, mailbox::Type::detach_volume, mailbox::Status::unknown_device);
        return;
    }
    // request is idempotent: a function already asked (an earlier detach
    // went busy) is asked again, which changes nothing on the role.
    const auto state = port->eject({.fn = detach.device.function, .op = oar::EjectOp::request});
    if (!state) {
        refuse(seq, mailbox::Type::detach_volume, link_status(state.error()));
        return;
    }
    const auto t = now();
    auto [it, fresh] = _ejecting.try_emplace(id);
    it->second.volume = detach.volume_id;
    it->second.next_query = t + _config.eject_poll_interval;
    if (fresh) {
        audit(AuditRecord::of(AuditEvent::eject_requested)
                  .with_seq(seq)
                  .with_vm(detach.vm_id)
                  .with_volume(detach.volume_id)
                  .with_function(id));
        report_attachment(detach.volume_id, detach.device.slot,
                          proto::AttachmentState::eject_requested);
    }
    note_eject(id, *state);
    if (*state == oar::EjectState::released) {
        ++_stats.detaches_released;
        relay(seq, slot, detach, Undo{});
        return;
    }
    _waiting = Waiting{.seq = seq,
                       .slot = slot,
                       .body = detach,
                       .deadline = t + std::chrono::seconds{detach.timeout_s}};
}

auto CommandRouter::withdraw(std::uint64_t seq, const mailbox::WithdrawDetach& withdraw) -> void {
    const auto id = function_id(withdraw.device);
    auto* port = port_for(withdraw.device.slot);
    if (port == nullptr) {
        refuse(seq, mailbox::Type::withdraw_detach, mailbox::Status::unknown_device);
        return;
    }
    // Always ask the role, even with nothing pending here: cancel is
    // idempotent there, and a request helm forgot (a restart) is cleared.
    const auto state = port->eject({.fn = withdraw.device.function, .op = oar::EjectOp::cancel});
    if (!state) {
        refuse(seq, mailbox::Type::withdraw_detach, link_status(state.error()));
        return;
    }
    if (_ejecting.erase(id) != 0) {
        ++_stats.detaches_withdrawn;
        audit(AuditRecord::of(AuditEvent::detach_withdrawn)
                  .with_seq(seq)
                  .with_vm(withdraw.vm_id)
                  .with_volume(withdraw.volume_id)
                  .with_function(id));
        report_attachment(withdraw.volume_id, withdraw.device.slot,
                          proto::AttachmentState::attached);
    }
    audit(AuditRecord::of(AuditEvent::command_outcome)
              .with_seq(seq)
              .with_command(command_code(mailbox::Type::withdraw_detach))
              .with_status(status_code(mailbox::Status::ok)));
    finish(seq, mailbox::Type::withdraw_detach, mailbox::Status::ok);
}

auto CommandRouter::query_eject(FunctionId id) -> std::optional<oar::EjectState> {
    const auto it = _ejecting.find(id);
    auto* port = port_for(slot_of(id));
    if (it == _ejecting.end() || port == nullptr) {
        return std::nullopt;
    }
    if (it->second.released) {
        return oar::EjectState::released;
    }
    const auto state = port->eject({.fn = function_number_of(id), .op = oar::EjectOp::query});
    if (!state) {
        return std::nullopt;
    }
    note_eject(id, *state);
    return *state;
}

auto CommandRouter::note_eject(FunctionId id, oar::EjectState state) -> void {
    const auto it = _ejecting.find(id);
    if (it == _ejecting.end() || it->second.released) {
        return;
    }
    if (state == oar::EjectState::released) {
        it->second.released = true;
        const auto info = _pool->find(id);
        audit(AuditRecord::of(AuditEvent::eject_released)
                  .with_vm(info && info->owner ? *info->owner : VmId{0})
                  .with_volume(it->second.volume)
                  .with_function(id));
        report_attachment(it->second.volume, slot_of(id), proto::AttachmentState::released);
    }
}

auto CommandRouter::poll_ejects(Clock::time_point t) -> void {
    if (_waiting) {
        const auto id = function_id(_waiting->body.device);
        auto it = _ejecting.find(id);
        const bool due = it == _ejecting.end() || t >= it->second.next_query;
        if (due && it != _ejecting.end()) {
            it->second.next_query = t + _config.eject_poll_interval;
        }
        if (due && query_eject(id) == oar::EjectState::released) {
            auto w = std::move(*_waiting);
            _waiting.reset();
            ++_stats.detaches_released;
            relay(w.seq, w.slot, w.body, Undo{});
        } else if (t >= _waiting->deadline) {
            // The guest still holds it: stay attached and serving
            // (Requirement 3.3). The request stays set.
            auto w = std::move(*_waiting);
            _waiting.reset();
            ++_stats.detaches_busy;
            if (it != _ejecting.end()) {
                it->second.busy = true;
            }
            audit(AuditRecord::of(AuditEvent::detach_busy)
                      .with_seq(w.seq)
                      .with_vm(w.body.vm_id)
                      .with_volume(w.body.volume_id)
                      .with_function(id));
            report_attachment(w.body.volume_id, w.body.device.slot, proto::AttachmentState::busy);
            finish(w.seq, mailbox::Type::detach_volume, mailbox::Status::busy);
        }
        if (!_waiting) {
            pump();
        }
    }
    // Busy detaches: a guest that lets go later is reported, so the
    // controller can detach again.
    for (auto& [id, e] : _ejecting) {
        if (!e.busy || e.released || t < e.next_query) {
            continue;
        }
        e.next_query = t + _config.eject_poll_interval;
        (void)query_eject(id);
    }
}

auto CommandRouter::report_attachment(VolumeId volume, std::uint8_t slot,
                                      proto::AttachmentState state) -> void {
    const auto it = _network.find(volume);
    if (it == _network.end() || it->second.attached_by == 0 || it->second.attachment == 0 ||
        it->second.generation == 0) {
        return;
    }
    _reports->report(proto::AttachmentStatus{.attachment_id = it->second.attachment,
                                             .volume_id = volume,
                                             .generation = it->second.generation,
                                             .state = state,
                                             .slot = slot,
                                             .in_flight = 0});
}

auto CommandRouter::fenced(const NetworkVolume& net) const -> bool {
    const auto c = proto::decode_replica_config(net.frame);
    if (!c) {
        return false;
    }
    // hold authorizes a session by the server its certificate names and
    // the generation, so the attachment is fenced once no entry grants
    // that pair to this server.
    return std::ranges::none_of(c->attachments, [&](const proto::VolumeAttachment& a) {
        return a.server_id == _config.server_id && a.attachment_id == net.attachment &&
               a.generation == net.generation;
    });
}

auto CommandRouter::reserve(VmId vm, const mailbox::DeviceRef& device, Undo& undo)
    -> std::expected<FunctionId, mailbox::Status> {
    const auto id = function_id(device);
    const auto info = _pool->find(id);
    if (!info || info->type != static_cast<FunctionType>(device.type) ||
        port_for(device.slot) == nullptr) {
        return std::unexpected(mailbox::Status::unknown_device);
    }
    if (!assign(id, vm)) {
        return std::unexpected(mailbox::Status::conflict);
    }
    undo.reserved = id;
    return id;
}

auto CommandRouter::assign(FunctionId id, VmId vm) -> bool {
    const auto before = _pool->find(id);
    if (!before || !_pool->assign(id, vm)) {
        return false;
    }
    report_transition(id, before->state, *_pool->find(id), vm);
    return true;
}

auto CommandRouter::prepare(std::uint64_t seq, const mailbox::Body& body, Undo& undo)
    -> std::expected<void, mailbox::Status> {
    using mailbox::Status;

    if (const auto* c = std::get_if<mailbox::CreateVm>(&body)) {
        if (_vms.contains(c->vm_id)) {
            return std::unexpected(Status::conflict);
        }
        if (auto k = _keys->create_vm_key(c->vm_id); !k) {
            return std::unexpected(k.error() == KeyError::duplicate_vm ? Status::conflict
                                                                       : Status::internal_error);
        }
        undo.created_vm_key = c->vm_id;
        audit(AuditRecord::of(AuditEvent::vm_key_created).with_seq(seq).with_vm(c->vm_id));
        // Direct drives (storage-vm-nvme Requirement 20.2): each one hull
        // last said was ready, and free here.
        for (const auto& d : c->drives) {
            const auto id = function_id(d);
            const auto info = _pool->find(id);
            const auto hull = _direct_drives.find(id);
            if (!info || info->type != FunctionType::nvme_drive || hull == _direct_drives.end()) {
                return std::unexpected(Status::unknown_device);
            }
            if (hull->second.state != mailbox::DirectDriveState::ready || !assign(id, c->vm_id)) {
                return std::unexpected(Status::conflict);
            }
            undo.drives.push_back(id);
        }
        return {};
    }

    if (const auto* a = std::get_if<mailbox::AttachDevice>(&body)) {
        const auto type = static_cast<FunctionType>(a->device.type);
        oar::FunctionConfig config;
        if (type == FunctionType::nic_vf) {
            // decode_attach_device has checked these (non-zero VNI and NIC
            // ID, locally administered unicast MAC).
            config = oar::NicConfig{.nic_id = a->nic_id, .vni = a->vni, .mac = a->mac};
        }
        auto reserved = reserve(a->vm_id, a->device, undo);
        if (!reserved) {
            return std::unexpected(reserved.error());
        }
        auto* port = port_for(a->device.slot);
        if (port == nullptr) {  // reserve() checked; say so to the optimizer
            return std::unexpected(Status::unknown_device);
        }
        auto ok = port->prepare_function(
            {.fn = a->device.function, .type = type, .vm_id = a->vm_id, .config = config});
        if (!ok) {
            return std::unexpected(link_status(ok.error()));
        }
        return {};
    }

    if (const auto* d = std::get_if<mailbox::DetachDevice>(&body)) {
        const auto info = _pool->find(function_id(d->device));
        if (!info || info->type != static_cast<FunctionType>(d->device.type)) {
            return std::unexpected(Status::unknown_device);
        }
        if (info->state != FunctionState::assigned || info->owner != d->vm_id) {
            return std::unexpected(Status::conflict);
        }
        return {};
    }

    if (const auto* c = std::get_if<mailbox::CreateVolume>(&body);
        c != nullptr && c->image_store != 0) {
        if (_volumes.contains(c->volume_id) || _keys->owner(c->volume_id)) {
            return std::unexpected(Status::conflict);
        }
        if (!_keys->find_vm_key(c->owner_vm)) {
            return std::unexpected(Status::unknown_vm);
        }
        const auto slot = storage_slot();
        if (!slot) {
            return std::unexpected(Status::insufficient_resources);
        }
        // An encrypted image: the controller sent K_img for this volume
        // ahead of the command. It becomes the volume's key, wrapped by the
        // owner's VM key, and the role keeps that on the media as it would
        // a disk volume's (task 15). Without one the image must be plain;
        // the role refuses to attach an encrypted image that has no key.
        std::optional<WrappedVolumeKey> image_key;
        if (_keys->image_key(c->volume_id)) {
            if (auto k = _keys->import_image_key(c->volume_id, c->owner_vm); !k) {
                switch (k.error()) {
                    case KeyError::wrong_vm:  // K_img was sent for another owner
                        return std::unexpected(Status::conflict);
                    case KeyError::unknown_vm:
                        return std::unexpected(Status::unknown_vm);
                    default:
                        return std::unexpected(Status::internal_error);
                }
            }
            undo.created_volume_key = c->volume_id;
            audit(AuditRecord::of(AuditEvent::volume_key_created)
                      .with_seq(seq)
                      .with_vm(c->owner_vm)
                      .with_volume(c->volume_id));
            image_key = _keys->find_volume_key(c->volume_id);
            if (!image_key) {
                return std::unexpected(Status::internal_error);
            }
        }
        auto* port = port_for(*slot);
        if (port == nullptr) {  // storage_slot() checked; say so to the optimizer
            return std::unexpected(Status::insufficient_resources);
        }
        auto stored = port->create_volume(
            {.volume_id = c->volume_id,
             .owner_vm = c->owner_vm,
             .capacity_sectors = std::uint64_t{c->size_gib} << gib_sector_shift,
             .block_size = oar::sector_size,
             .wrapped_key = image_key ? image_key->key.bytes() : std::span<const std::byte>{},
             .image_store = c->image_store,
             .image_name = c->image_name});
        if (!stored) {
            return std::unexpected(link_status(stored.error()));
        }
        undo.stored_volume = StoredVolume{.volume = c->volume_id, .slot = *slot};
        return {};
    }

    if (const auto* c = std::get_if<mailbox::CreateVolume>(&body)) {
        if (_volumes.contains(c->volume_id)) {
            return std::unexpected(Status::conflict);
        }
        if (auto k = _keys->create_volume_key(c->volume_id, c->owner_vm); !k) {
            switch (k.error()) {
                case KeyError::unknown_vm:
                    return std::unexpected(Status::unknown_vm);
                case KeyError::duplicate_volume:
                    return std::unexpected(Status::conflict);
                default:
                    return std::unexpected(Status::internal_error);
            }
        }
        undo.created_volume_key = c->volume_id;
        audit(AuditRecord::of(AuditEvent::volume_key_created)
                  .with_seq(seq)
                  .with_vm(c->owner_vm)
                  .with_volume(c->volume_id));
        const auto slot = storage_slot();
        if (!slot) {
            return std::unexpected(Status::insufficient_resources);
        }
        const auto wrapped = _keys->find_volume_key(c->volume_id);
        if (!wrapped) {
            return std::unexpected(Status::internal_error);
        }
        auto* port = port_for(*slot);
        if (port == nullptr) {  // storage_slot() checked; say so to the optimizer
            return std::unexpected(Status::insufficient_resources);
        }
        auto stored =
            port->create_volume({.volume_id = c->volume_id,
                                 .owner_vm = c->owner_vm,
                                 .capacity_sectors = std::uint64_t{c->size_gib} << gib_sector_shift,
                                 .block_size = oar::sector_size,
                                 .wrapped_key = wrapped->key.bytes(),
                                 .image_store = 0,
                                 .image_name = {}});
        if (!stored) {
            // Not marked for undo: a refused create (the volume exists on
            // the media, say) must not be answered by erasing it.
            return std::unexpected(link_status(stored.error()));
        }
        undo.stored_volume = StoredVolume{.volume = c->volume_id, .slot = *slot};
        return {};
    }

    if (const auto* d = std::get_if<mailbox::DeleteVolume>(&body)) {
        if (!volume_owner(d->volume_id)) {
            return std::unexpected(Status::unknown_volume);
        }
        if (_attached.contains(d->volume_id) || is_converting(d->volume_id)) {
            return std::unexpected(Status::conflict);
        }
        return {};
    }

    if (const auto* a = std::get_if<mailbox::AttachVolume>(&body)) {
        if (is_converting(a->volume_id)) {
            return std::unexpected(Status::conflict);
        }
        if (auto ok = check_target_pairing(*a); !ok) {
            return ok;
        }
        const auto owner = volume_owner(a->volume_id);
        if (!owner && _network.contains(a->volume_id)) {
            return prepare_network_attach(*a, undo);
        }
        if (!owner) {
            return std::unexpected(Status::unknown_volume);
        }
        if (*owner != a->vm_id || _attached.contains(a->volume_id)) {
            return std::unexpected(Status::conflict);
        }
        // Only the board that stores the volume can serve it.
        if (const auto v = _volumes.find(a->volume_id);
            v != _volumes.end() && v->second.slot != a->device.slot) {
            return std::unexpected(Status::conflict);
        }
        auto reserved = reserve(a->vm_id, a->device, undo);
        if (!reserved) {
            return std::unexpected(reserved.error());
        }
        auto* port = port_for(a->device.slot);
        if (port == nullptr) {  // reserve() checked; say so to the optimizer
            return std::unexpected(Status::unknown_device);
        }
        auto ok =
            port->prepare_function({.fn = a->device.function,
                                    .type = FunctionType::blk_fn,
                                    .vm_id = a->vm_id,
                                    .config = oar::BlkConfig{.volume_id = a->volume_id,
                                                             .interface = guest_interface(*a)}});
        if (!ok) {
            return std::unexpected(link_status(ok.error()));
        }
        // The key goes on commit, after the VMM has opened (and reset) the
        // function. Its cleaning, should the attach fail, closes the volume
        // (and a target's logins with it).
        return prepare_target(*a, *port, undo);
    }

    if (const auto* d = std::get_if<mailbox::DetachVolume>(&body)) {
        if (auto ok = check_attached(d->volume_id, d->vm_id, d->device); !ok) {
            return ok;
        }
        // Removing a network volume the guest may still be using needs the
        // attachment fenced first, so no request of its can reach the
        // volume afterwards (Requirements 3.5, 3.6): the controller
        // publishes a config without its generation before it forces.
        // Under wait, the guest's release is what makes it safe.
        const auto net = _network.find(d->volume_id);
        const bool network = net != _network.end() && net->second.attached_by != 0;
        if (network && d->policy != mailbox::DetachPolicy::wait && !fenced(net->second)) {
            return std::unexpected(Status::conflict);
        }
        return {};
    }

    if (const auto* w = std::get_if<mailbox::WithdrawDetach>(&body)) {
        return check_attached(w->volume_id, w->vm_id, w->device);
    }

    if (const auto* r = std::get_if<mailbox::RewrapVolume>(&body)) {
        if (is_image_volume(r->volume_id) && !_keys->owner(r->volume_id)) {
            return std::unexpected(Status::unsupported);  // a plain image: no key to rewrap
        }
        const auto owner = _keys->owner(r->volume_id);
        if (!owner) {
            return std::unexpected(Status::unknown_volume);
        }
        if (*owner != r->from_vm || _attached.contains(r->volume_id) ||
            is_converting(r->volume_id)) {
            return std::unexpected(Status::conflict);
        }
        if (!_keys->find_vm_key(r->to_vm)) {
            return std::unexpected(Status::unknown_vm);
        }
        return {};
    }

    if (const auto* c = std::get_if<mailbox::ConvertVolume>(&body)) {
        return prepare_convert(*c);
    }

    // DESTROY_VM, LIST_VMS, VM_STATUS, CREATE_NETWORK, DELETE_NETWORK: hull
    // decides; helm commits on its answer.
    return {};
}

// ---- local <-> network conversion ---------------------------------------

auto CommandRouter::is_converting(VolumeId volume) const -> bool {
    return _converting.contains(volume) || std::ranges::any_of(_converting, [&](const auto& entry) {
               return entry.second.network == volume;
           });
}

auto CommandRouter::prepare_convert(const mailbox::ConvertVolume& convert)
    -> std::expected<void, mailbox::Status> {
    using mailbox::Status;
    const auto local = convert.local_volume_id;
    const auto network = convert.network_volume_id;
    if (is_image_volume(local)) {
        return std::unexpected(Status::unsupported);  // an image's overlay is not a volume to copy
    }
    const auto owner = _keys->owner(local);
    const auto stored = _volumes.find(local);
    if (!owner || stored == _volumes.end()) {
        return std::unexpected(Status::unknown_volume);
    }
    if (*owner != convert.owner_vm || _attached.contains(local) || is_converting(local) ||
        is_converting(network)) {
        return std::unexpected(Status::conflict);
    }
    const auto net = _network.find(network);
    if (net == _network.end()) {
        return std::unexpected(Status::unknown_volume);
    }
    if (net->second.attached_by != 0 || _attached.contains(network)) {
        return std::unexpected(Status::conflict);
    }
    const auto att = network_attachment(network);
    if (!att) {
        return std::unexpected(att.error());
    }
    // The key must be here before the copy: it goes to the role on commit.
    const auto key = _keys->attachment_key(att->attachment_id);
    if (!key || key->generation != att->generation || key->volume_id != network) {
        return std::unexpected(Status::unknown_volume);
    }
    auto* port = port_for(stored->second.slot);
    if (port == nullptr) {
        return std::unexpected(Status::internal_error);
    }
    // The role opens the network volume from this config; one that cannot
    // take it (not a storage role, a stale epoch) refuses here, before
    // hull sees the command.
    if (auto ok = port->replica_config(net->second.frame); !ok) {
        return std::unexpected(link_status(ok.error()));
    }
    return {};
}

auto CommandRouter::start_conversion(std::uint64_t seq, const mailbox::ConvertVolume& convert)
    -> void {
    const auto local = convert.local_volume_id;
    const auto stored = _volumes.find(local);
    const auto att = network_attachment(convert.network_volume_id);
    Conversion c{.network = convert.network_volume_id,
                 .attachment = att ? att->attachment_id : 0,
                 .direction = convert.direction,
                 .slot = stored == _volumes.end() ? std::uint8_t{0} : stored->second.slot,
                 .seq = seq,
                 .next_query = now() + _config.conversion_poll_interval,
                 .failures = 0};
    auto* port = stored == _volumes.end() ? nullptr : port_for(c.slot);
    bool started = false;
    oar::CopyAnswer answer;
    if (port != nullptr && att) {
        auto local_key = _keys->unwrap_volume_key(local, convert.owner_vm);
        auto network_key = _keys->open_attachment_key(att->attachment_id, att->generation);
        if (local_key && network_key) {
            auto r = port->copy_volume(
                {.op = oar::CopyOp::start,
                 .direction = convert.direction == mailbox::ConvertDirection::to_network
                                  ? oar::CopyDirection::to_network
                                  : oar::CopyDirection::to_local,
                 .mib_per_s = convert.mib_per_s,
                 .local_volume_id = local,
                 .network_volume_id = convert.network_volume_id,
                 .attachment_id = att->attachment_id,
                 .generation = att->generation,
                 .local_key = std::nullopt,
                 .network_key = std::nullopt},
                std::move(*local_key), std::move(*network_key));
            if (r) {
                started = true;
                answer = *r;
            }
        }
    }
    if (!started) {
        // The command itself succeeded (hull's ok); the copy did not.
        report_conversion(local, c, {}, proto::ConversionFailure::start);
        end_conversion(local, c, proto::ConversionFailure::start, 0);
        return;
    }
    audit(AuditRecord::of(AuditEvent::conversion_started)
              .with_seq(seq)
              .with_vm(convert.owner_vm)
              .with_volume(local));
    const auto [it, inserted] = _converting.insert_or_assign(local, c);
    (void)inserted;
    // A copy that finishes inside its start (an empty volume) is reported
    // and released at the first poll, like any other.
    report_conversion(local, it->second, answer, proto::ConversionFailure::none);
}

auto CommandRouter::poll_conversions(Clock::time_point t) -> void {
    for (auto it = _converting.begin(); it != _converting.end();) {
        auto& [local, c] = *it;
        if (t < c.next_query) {
            ++it;
            continue;
        }
        c.next_query = t + _config.conversion_poll_interval;
        auto* port = port_for(c.slot);
        auto answer = port == nullptr
                          ? std::expected<oar::CopyAnswer, LinkError>{std::unexpected(LinkError{
                                .code = LinkErrc::disconnected, .status = oar::Status::ok})}
                          : port->copy_volume(copy_request(oar::CopyOp::query, local, c.network),
                                              std::nullopt, std::nullopt);
        if (!answer) {
            if (++c.failures < _config.max_conversion_query_failures) {
                ++it;
                continue;
            }
        } else {
            c.failures = 0;
        }
        proto::ConversionFailure failure = proto::ConversionFailure::none;
        bool ended = true;
        if (!answer || answer->state == oar::CopyVolumeState::none) {
            failure = proto::ConversionFailure::lost;
        } else if (answer->state == oar::CopyVolumeState::failed) {
            failure = static_cast<proto::ConversionFailure>(std::to_underlying(answer->failure));
            if (failure == proto::ConversionFailure::none) {
                failure = proto::ConversionFailure::lost;  // a failure the role did not name
            }
        } else if (answer->state == oar::CopyVolumeState::copying) {
            ended = false;
        }
        const auto progress = answer.value_or(oar::CopyAnswer{});
        report_conversion(local, c, progress, failure);
        if (!ended) {
            ++it;
            continue;
        }
        const auto done = *it;
        it = _converting.erase(it);
        end_conversion(done.first, done.second, failure, progress.written_bytes);
    }
}

auto CommandRouter::report_conversion(VolumeId local, const Conversion& c,
                                      const oar::CopyAnswer& answer,
                                      proto::ConversionFailure failure) -> void {
    proto::ConversionState state = proto::ConversionState::copying;
    if (failure != proto::ConversionFailure::none) {
        state = proto::ConversionState::failed;
    } else if (answer.state == oar::CopyVolumeState::completed) {
        state = proto::ConversionState::completed;
    }
    // The role's figures, kept within what the report allows.
    const auto total = answer.total_bytes;
    _reports->report(
        proto::ConversionProgress{.local_volume_id = local,
                                  .network_volume_id = c.network,
                                  .total_bytes = total,
                                  .done_bytes = std::min(answer.done_bytes, total),
                                  .written_bytes = std::min(answer.written_bytes, total),
                                  .direction = c.direction == mailbox::ConvertDirection::to_network
                                                   ? proto::ConversionDirection::to_network
                                                   : proto::ConversionDirection::to_local,
                                  .state = state,
                                  .failure = failure,
                                  .slot = c.slot});
}

auto CommandRouter::end_conversion(VolumeId local, const Conversion& c,
                                   proto::ConversionFailure failure, std::uint64_t written)
    -> void {
    if (failure == proto::ConversionFailure::none) {
        ++_stats.conversions_completed;
        audit(AuditRecord::of(AuditEvent::conversion_completed)
                  .with_seq(c.seq)
                  .with_volume(local)
                  .with_count(written));
    } else {
        ++_stats.conversions_failed;
        audit(AuditRecord::of(AuditEvent::conversion_failed)
                  .with_seq(c.seq)
                  .with_volume(local)
                  .with_status(std::to_underlying(failure)));
    }
    // Released even after a start that failed: a start that timed out may
    // have begun on the role. Releasing a copy the role does not have is a
    // no-op, and one that fails leaves only a copier the next delete or
    // restart drops.
    if (auto* port = port_for(c.slot); port != nullptr) {
        (void)port->copy_volume(copy_request(oar::CopyOp::release, local, c.network), std::nullopt,
                                std::nullopt);
    }
    // The utility attachment served this copy only: the controller retires it.
    if (c.attachment != 0) {
        _keys->drop_attachment_key(c.attachment);
    }
    drop_unattached(c.network);
}

auto CommandRouter::check_attached(VolumeId volume, VmId vm, const mailbox::DeviceRef& device) const
    -> std::expected<void, mailbox::Status> {
    using mailbox::Status;
    const auto net = _network.find(volume);
    const bool network = net != _network.end() && net->second.attached_by != 0;
    if (!network && !volume_owner(volume)) {
        return std::unexpected(Status::unknown_volume);
    }
    if (network && net->second.attached_by != vm) {
        return std::unexpected(Status::conflict);
    }
    const auto id = function_id(device);
    const auto it = _attached.find(volume);
    const auto info = _pool->find(id);
    if (it == _attached.end() || it->second.function != id || !info ||
        info->state != FunctionState::assigned || info->owner != vm) {
        return std::unexpected(Status::conflict);
    }
    return {};
}

auto CommandRouter::compensate(std::uint64_t seq, Undo& undo) -> void {
    if (undo.stored_volume) {
        auto* port = port_for(undo.stored_volume->slot);
        if (port == nullptr || !port->delete_volume({.volume_id = undo.stored_volume->volume})) {
            ++_stats.storage_failures;
        }
    }
    if (undo.reserved && pool_event(*undo.reserved, PoolEvent::attach_failed)) {
        start_cleaning(*undo.reserved);
    }
    // hull cold-plugs a CREATE_VM's drives only once it said ok, and its
    // VM never ran with them: no sanitize stands between.
    for (const auto id : undo.drives) {
        if (pool_event(id, PoolEvent::attach_failed)) {
            start_cleaning(id);
        }
    }
    if (undo.created_volume_key && _keys->destroy_volume_key(*undo.created_volume_key)) {
        audit(AuditRecord::of(AuditEvent::volume_key_destroyed)
                  .with_seq(seq)
                  .with_volume(*undo.created_volume_key));
    }
    if (undo.created_vm_key) {
        if (auto erased = _keys->destroy_vm_key(*undo.created_vm_key)) {
            audit(AuditRecord::of(AuditEvent::vm_key_destroyed)
                      .with_seq(seq)
                      .with_vm(*undo.created_vm_key)
                      .with_count(erased->size()));
        }
    }
    undo = Undo{};
}

auto CommandRouter::commit(std::uint64_t seq, const mailbox::Body& body, const Undo& undo) -> void {
    if (const auto* c = std::get_if<mailbox::CreateVm>(&body)) {
        _vms[c->vm_id] = Vm{.vcpus = c->vcpus, .memory_mib = c->memory_mib};
    } else if (const auto* d = std::get_if<mailbox::DestroyVm>(&body)) {
        for (const auto id : _pool->held_by(d->vm_id)) {
            if (_pool->find(id)->state == FunctionState::assigned && release(id, d->vm_id) &&
                oar::is_target_function(function_number_of(id))) {
                target_released(id);
            }
        }
        const bool had_target = std::ranges::any_of(_attached, [&](const auto& entry) {
            return entry.second.target && entry.second.command.vm_id == d->vm_id;
        });
        std::erase_if(_attached,
                      [&](const auto& entry) { return volume_owner(entry.first) == d->vm_id; });
        std::vector<VolumeId> detached;
        for (auto& [volume, net] : _network) {
            if (net.attached_by == d->vm_id) {
                _attached.erase(volume);
                forget_attachment(net);
                detached.push_back(volume);
            }
        }
        for (const auto volume : detached) {
            drop_unattached(volume);
        }
        if (had_target) {
            update_storage_ports(d->vm_id);
        }
        if (!d->persist_volumes) {
            // Plain image volumes have no key to erase: only their
            // descriptors go. An encrypted image's K_img copy goes with
            // the VM key, below, like a disk volume's key.
            std::vector<VolumeId> images;
            for (const auto& [id, volume] : _volumes) {
                if (volume.image && volume.owner == d->vm_id && !_keys->owner(id)) {
                    images.push_back(id);
                }
            }
            for (const auto volume : images) {
                erase_volume(volume);
                _volumes.erase(volume);
            }
            if (auto erased = _keys->destroy_vm_key(d->vm_id)) {
                audit(AuditRecord::of(AuditEvent::vm_key_destroyed)
                          .with_seq(seq)
                          .with_vm(d->vm_id)
                          .with_count(erased->size()));
                for (const auto volume : *erased) {
                    erase_volume(volume);
                    _volumes.erase(volume);
                }
            }
        }
        _vms.erase(d->vm_id);
    } else if (const auto* dd = std::get_if<mailbox::DetachDevice>(&body)) {
        if (!release(function_id(dd->device), dd->vm_id, std::chrono::seconds{dd->timeout_s})) {
            ++_stats.inconsistencies;
        }
    } else if (const auto* cv = std::get_if<mailbox::CreateVolume>(&body)) {
        _volumes[cv->volume_id] =
            Volume{.owner = cv->owner_vm,
                   .size_gib = cv->size_gib,
                   .slot = undo.stored_volume ? undo.stored_volume->slot : std::uint8_t{0},
                   .image = cv->image_store != 0};
    } else if (const auto* dv = std::get_if<mailbox::DeleteVolume>(&body)) {
        // A plain image volume has nothing to crypto-erase: each
        // attachment's key died with the attachment. An encrypted one's
        // copy of K_img goes like a disk volume's key.
        if (_keys->destroy_volume_key(dv->volume_id)) {
            audit(AuditRecord::of(AuditEvent::volume_key_destroyed)
                      .with_seq(seq)
                      .with_volume(dv->volume_id));
        } else if (!is_image_volume(dv->volume_id)) {
            ++_stats.inconsistencies;
        }
        _keys->drop_image_key(dv->volume_id);
        erase_volume(dv->volume_id);
        _volumes.erase(dv->volume_id);
    } else if (const auto* av = std::get_if<mailbox::AttachVolume>(&body)) {
        _attached.insert_or_assign(
            av->volume_id,
            Attachment{.function = function_id(av->device), .command = *av, .target = undo.target});
        if (const auto net = _network.find(av->volume_id);
            net != _network.end() && !volume_owner(av->volume_id)) {
            if (const auto att = network_attachment(av->volume_id)) {
                net->second.attached_by = av->vm_id;
                net->second.attachment = att->attachment_id;
                net->second.generation = att->generation;
            }
        }
        deliver_volume_key(seq, *av);
        if (undo.target) {
            update_storage_ports(av->vm_id);
        }
        // An iSCSI attachment may be the VM's boot volume: hull decides,
        // and its firmware needs the logins (storage-vm-nvme task 17d).
        if (undo.target && undo.target->interface() == proto::GuestBlockInterface::iscsi &&
            undo.target->secret().size() == mailbox::iscsi_boot_secret_size &&
            undo.target->peer_secret().size() == mailbox::iscsi_boot_secret_size) {
            mailbox::IScsiBoot boot{
                .vm_id = av->vm_id, .volume_id = av->volume_id, .secret = {}, .peer_secret = {}};
            std::ranges::copy(undo.target->secret(), boot.secret.begin());
            std::ranges::copy(undo.target->peer_secret(), boot.peer_secret.begin());
            _iscsi_boot.push_back({.body = boot, .posted = false});
            std::ranges::fill(boot.secret, '\0');
            std::ranges::fill(boot.peer_secret, '\0');
        }
    } else if (const auto* xv = std::get_if<mailbox::DetachVolume>(&body)) {
        if (!release(function_id(xv->device), xv->vm_id, std::chrono::seconds{xv->timeout_s})) {
            ++_stats.inconsistencies;
        } else if (oar::is_target_function(xv->device.function)) {
            target_released(function_id(xv->device));
        }
        const auto gone = _attached.find(xv->volume_id);
        const bool target = gone != _attached.end() && gone->second.target;
        _attached.erase(xv->volume_id);  // and with it helm's copy of the logins
        if (const auto net = _network.find(xv->volume_id); net != _network.end()) {
            forget_attachment(net->second);
        }
        drop_unattached(xv->volume_id);
        if (target) {
            update_storage_ports(xv->vm_id);
        }
    } else if (const auto* r = std::get_if<mailbox::RewrapVolume>(&body)) {
        if (_keys->rewrap(r->volume_id, r->to_vm)) {
            audit(AuditRecord::of(AuditEvent::volume_key_rewrapped)
                      .with_seq(seq)
                      .with_vm(r->to_vm)
                      .with_volume(r->volume_id));
            auto it = _volumes.find(r->volume_id);
            if (it != _volumes.end()) {
                it->second.owner = r->to_vm;
            }
            const auto wrapped = _keys->find_volume_key(r->volume_id);
            auto* port = it == _volumes.end() ? nullptr : port_for(it->second.slot);
            if (!wrapped || port == nullptr ||
                !port->rewrap_volume({.volume_id = r->volume_id,
                                      .owner_vm = r->to_vm,
                                      .wrapped_key = wrapped->key.bytes()})) {
                ++_stats.storage_failures;
            }
        } else {
            ++_stats.inconsistencies;
        }
    } else if (const auto* cv2 = std::get_if<mailbox::ConvertVolume>(&body)) {
        start_conversion(seq, *cv2);
    } else if (const auto* cn = std::get_if<mailbox::CreateNetwork>(&body)) {
        _networks.try_emplace(cn->vni, 0);
    } else if (const auto* dn = std::get_if<mailbox::DeleteNetwork>(&body)) {
        _networks.erase(dn->vni);
    }
}

auto CommandRouter::deliver_volume_key(std::uint64_t seq, const mailbox::AttachVolume& attach)
    -> void {
    const auto id = function_id(attach.device);
    auto* port = port_for(attach.device.slot);
    // An image volume's key exists only for this attachment; a network
    // volume's is the controller's, opened for this attachment. An
    // encrypted image volume's own (wrapped) key is K_img, which goes
    // along with that ephemeral key.
    const auto net = _network.find(attach.volume_id);
    const bool image = is_image_volume(attach.volume_id);
    auto key = net != _network.end() && net->second.attached_by == attach.vm_id
                   ? _keys->open_attachment_key(net->second.attachment, net->second.generation)
               : image ? _keys->create_ephemeral_key()
                       : _keys->unwrap_volume_key(attach.volume_id, attach.vm_id);
    std::optional<std::expected<ScopedKey, KeyError>> image_key;
    if (image && _keys->owner(attach.volume_id)) {
        image_key = _keys->unwrap_volume_key(attach.volume_id, attach.vm_id);
    }
    bool delivered = false;
    if (port != nullptr && key && (!image_key || image_key->has_value())) {
        std::optional<ScopedKey> k_img;
        if (image_key) {
            k_img = std::move(**image_key);
        }
        delivered = port->deliver_key(attach.device.function, attach.volume_id, std::move(*key),
                                      std::move(k_img))
                        .has_value();
    }
    const auto record = AuditRecord::of(delivered ? AuditEvent::volume_key_delivered
                                                  : AuditEvent::volume_key_delivery_failed)
                            .with_seq(seq)
                            .with_vm(attach.vm_id)
                            .with_volume(attach.volume_id)
                            .with_function(id);
    audit(record);
    if (!delivered) {
        ++_stats.key_delivery_failures;
        _reports->report(proto::HostFaultReport{.code = proto::FaultCode::device_lost,
                                                .slot = attach.device.slot,
                                                .detail = attach.volume_id});
    }
}

auto CommandRouter::volume_owner(VolumeId volume) const -> std::optional<VmId> {
    if (const auto it = _volumes.find(volume); it != _volumes.end() && it->second.image) {
        return it->second.owner;
    }
    return _keys->owner(volume);
}

auto CommandRouter::on_replica_config(std::span<const std::byte> frame) -> bool {
    const auto c = proto::decode_replica_config(frame);
    if (!c) {
        return false;
    }
    const bool ours = std::ranges::any_of(c->attachments, [&](const proto::VolumeAttachment& a) {
        return a.server_id == _config.server_id;
    });
    auto it = _network.find(c->volume_id);
    if (it == _network.end()) {
        if (!ours || _network.size() >= max_network_volumes) {
            return false;
        }
        it = _network.try_emplace(c->volume_id).first;
    } else if (c->epoch < it->second.epoch) {
        return false;  // the roles refuse it too
    }
    it->second.epoch = c->epoch;
    it->second.frame.assign(frame.begin(), frame.end());
    // A volume no longer attached here is forgotten once it is detached;
    // until then the role must see the config that fences it.
    if (!ours && it->second.attached_by == 0 && !is_converting(c->volume_id)) {
        _network.erase(it);
    }
    return true;
}

auto CommandRouter::network_configs() const -> std::vector<std::span<const std::byte>> {
    std::vector<std::span<const std::byte>> out;
    out.reserve(_network.size());
    for (const auto& [volume, net] : _network) {
        out.emplace_back(net.frame);
    }
    return out;
}

auto CommandRouter::network_attachment(VolumeId volume) const
    -> std::expected<proto::VolumeAttachment, mailbox::Status> {
    const auto it = _network.find(volume);
    if (it == _network.end()) {
        return std::unexpected(mailbox::Status::unknown_volume);
    }
    const auto c = proto::decode_replica_config(it->second.frame);
    if (!c) {
        return std::unexpected(mailbox::Status::internal_error);
    }
    std::optional<proto::VolumeAttachment> found;
    for (const auto& a : c->attachments) {
        if (a.server_id != _config.server_id) {
            continue;
        }
        if (found) {
            return std::unexpected(mailbox::Status::conflict);  // two here: which one?
        }
        found = a;
    }
    if (!found) {
        return std::unexpected(mailbox::Status::unknown_volume);
    }
    return *found;
}

auto CommandRouter::prepare_network_attach(const mailbox::AttachVolume& attach, Undo& undo)
    -> std::expected<void, mailbox::Status> {
    using mailbox::Status;
    if (_attached.contains(attach.volume_id)) {
        return std::unexpected(Status::conflict);
    }
    const auto att = network_attachment(attach.volume_id);
    if (!att) {
        return std::unexpected(att.error());
    }
    // The key must be here before the attach: it is delivered on commit.
    const auto key = _keys->attachment_key(att->attachment_id);
    if (!key || key->generation != att->generation || key->volume_id != attach.volume_id) {
        return std::unexpected(Status::unknown_volume);
    }
    auto reserved = reserve(attach.vm_id, attach.device, undo);
    if (!reserved) {
        return std::unexpected(reserved.error());
    }
    auto* port = port_for(attach.device.slot);
    if (port == nullptr) {  // reserve() checked; say so to the optimizer
        return std::unexpected(mailbox::Status::unknown_device);
    }
    if (auto ok = port->replica_config(_network.at(attach.volume_id).frame); !ok) {
        return std::unexpected(link_status(ok.error()));
    }
    auto ok =
        port->prepare_function({.fn = attach.device.function,
                                .type = FunctionType::blk_fn,
                                .vm_id = attach.vm_id,
                                .config = oar::BlkConfig{.volume_id = attach.volume_id,
                                                         .attachment_id = att->attachment_id,
                                                         .generation = att->generation,
                                                         .interface = guest_interface(attach)}});
    if (!ok) {
        return std::unexpected(link_status(ok.error()));
    }
    return prepare_target(attach, *port, undo);
}

auto CommandRouter::check_target_pairing(const mailbox::AttachVolume& attach)
    -> std::expected<void, mailbox::Status> {
    if (oar::is_target_function(attach.device.function) != network_interface(attach)) {
        return std::unexpected(mailbox::Status::unsupported);
    }
    return {};
}

auto CommandRouter::prepare_target(const mailbox::AttachVolume& attach, OarPort& port, Undo& undo)
    -> std::expected<void, mailbox::Status> {
    if (!network_interface(attach)) {
        return {};
    }
    auto drawn = TargetCredentials::draw(static_cast<proto::GuestBlockInterface>(attach.interface),
                                         attach.vm_id);
    if (!drawn) {
        return std::unexpected(mailbox::Status::internal_error);
    }
    auto target = std::make_shared<const TargetCredentials>(std::move(*drawn));
    if (auto ok = port.target_access(target->access(attach.device.function)); !ok) {
        return std::unexpected(link_status(ok.error()));
    }
    undo.target = std::move(target);
    return {};
}

auto CommandRouter::target_released(FunctionId id) -> void {
    // No device stands behind a target function, so hull plugged nothing
    // and sends no DEVICE_RELEASED: released means cleaned now, which
    // takes the target down with its key and logins.
    _deadlines.erase(id);
    if (pool_event(id, PoolEvent::device_released)) {
        start_cleaning(id);
    }
}

auto CommandRouter::update_storage_ports(VmId vm) -> void {
    std::uint8_t ports = 0;
    std::vector<GuestLogin> logins;
    for (const auto& [volume, a] : _attached) {
        if (a.target && a.command.vm_id == vm) {
            ports |= oar::storage_port_of(a.target->interface());
            logins.push_back({.volume = volume,
                              .target_fn = a.command.device.function,
                              .credentials = a.target});
        }
    }
    if (_config.on_storage_ports) {
        _config.on_storage_ports(vm, ports);
    }
    if (_config.on_storage_logins) {
        _config.on_storage_logins(vm, std::move(logins));
    }
}

auto CommandRouter::target_credentials(VolumeId volume) const -> const TargetCredentials* {
    const auto it = _attached.find(volume);
    return it == _attached.end() ? nullptr : it->second.target.get();
}

auto CommandRouter::drop_unattached(VolumeId volume) -> void {
    const auto it = _network.find(volume);
    if (it != _network.end() && it->second.attached_by == 0 && !is_converting(volume) &&
        network_attachment(volume).error_or(mailbox::Status::ok) ==
            mailbox::Status::unknown_volume) {
        _network.erase(it);
    }
}

auto CommandRouter::forget_attachment(NetworkVolume& net) -> void {
    if (net.attachment != 0) {
        _keys->drop_attachment_key(net.attachment);
    }
    net.attached_by = 0;
    net.attachment = 0;
    net.generation = 0;
}

auto CommandRouter::is_image_volume(VolumeId volume) const -> bool {
    const auto it = _volumes.find(volume);
    return it != _volumes.end() && it->second.image;
}

auto CommandRouter::erase_volume(VolumeId volume) -> void {
    const auto it = _volumes.find(volume);
    auto* port = it == _volumes.end() ? nullptr : port_for(it->second.slot);
    if (port == nullptr || !port->delete_volume({.volume_id = volume})) {
        ++_stats.storage_failures;
    }
}

auto CommandRouter::refuse(std::uint64_t seq, mailbox::Type command, mailbox::Status status)
    -> void {
    ++_stats.refused;
    audit(AuditRecord::of(AuditEvent::command_refused)
              .with_seq(seq)
              .with_command(command_code(command))
              .with_status(status_code(status)));
    finish(seq, command, status);
}

auto CommandRouter::finish(std::uint64_t seq, mailbox::Type command, mailbox::Status status,
                           std::span<const std::byte> payload) -> void {
    Outcome outcome{.in_reply_to = seq,
                    .command = command_code(command),
                    .status = static_cast<proto::CommandStatus>(status),
                    .payload = {payload.begin(), payload.end()}};
    _history.insert_or_assign(seq, outcome);
    while (_history.size() > _config.outcome_history) {
        _history.erase(_history.begin());
    }
    _reports->report(std::move(outcome));
}

// ---- hull ------------------------------------------------------------------

auto CommandRouter::on_host_slot(const mailbox::Slot& slot) -> void {
    const auto msg = mailbox::decode(slot);
    if (!msg || mailbox::is_command(msg->header.type)) {
        ++_stats.stray_messages;
        return;
    }
    const auto body = mailbox::decode_body(*msg);
    if (!body) {
        ++_stats.stray_messages;
        return;
    }
    if (std::holds_alternative<mailbox::Response>(*body)) {
        on_response(*msg);
    } else {
        on_event(*body);
    }
}

auto CommandRouter::on_response(const mailbox::Message& msg) -> void {
    const auto rsp = std::get<mailbox::Response>(*mailbox::decode_body(msg));
    if (_in_flight && rsp.in_reply_to == _in_flight->seq &&
        rsp.command == mailbox::type_of(_in_flight->body)) {
        auto done = std::move(*_in_flight);
        _in_flight.reset();
        if (rsp.command == mailbox::Type::cell_key_chunk) {
            on_cell_key_response(done, rsp.status);
            pump();
            return;
        }
        if (rsp.command == mailbox::Type::host_power) {
            on_power_response(rsp.status);
            pump();
            return;
        }
        if (rsp.command == mailbox::Type::helm_disk_boot) {
            on_disk_boot_response(rsp.status, rsp.payload_bytes());
            pump();
            return;
        }
        if (rsp.command == mailbox::Type::vm_census) {
            on_census_response(rsp.status, rsp.payload_bytes());
            pump();
            return;
        }
        if (rsp.command == mailbox::Type::iscsi_boot) {
            on_iscsi_boot_response(rsp.status);
            pump();
            return;
        }
        if (rsp.command == mailbox::Type::helm_handover ||
            rsp.command == mailbox::Type::helm_group) {
            on_relay_response(rsp.status);
            pump();
            return;
        }
        if (mailbox::is_helm_command(rsp.command)) {
            on_standing_response(std::move(done), rsp.status);
            pump();
            return;
        }
        audit(AuditRecord::of(AuditEvent::command_outcome)
                  .with_seq(done.seq)
                  .with_command(command_code(rsp.command))
                  .with_status(status_code(rsp.status)));
        if (succeeded(rsp.status)) {
            commit(done.seq, done.body, done.undo);
        } else {
            compensate(done.seq, done.undo);
        }
        finish(done.seq, rsp.command, rsp.status, rsp.payload_bytes());
        pump();
        return;
    }
    ++_stats.stray_messages;
    if (_timed_out.erase(rsp.in_reply_to) != 0) {
        audit(AuditRecord::of(AuditEvent::late_response)
                  .with_seq(rsp.in_reply_to)
                  .with_command(command_code(rsp.command))
                  .with_status(status_code(rsp.status)));
    }
}

auto CommandRouter::on_event(const mailbox::Body& body) -> void {
    if (const auto* r = std::get_if<mailbox::DeviceReleased>(&body)) {
        const auto id = function_id(r->device);
        const auto info = _pool->find(id);
        if (!info || info->owner != r->vm_id) {
            ++_stats.inconsistencies;
            return;
        }
        // hull may reset a function before helm has processed the response
        // that released it (DESTROY_VM, or the VM died): hull is the
        // authority on what the VM still holds, so release it first.
        if (info->state == FunctionState::assigned && !release(id, r->vm_id)) {
            ++_stats.inconsistencies;
            return;
        }
        _deadlines.erase(id);
        if (r->reset == mailbox::ResetResult::ok) {
            if (pool_event(id, PoolEvent::device_released)) {
                start_cleaning(id);
            }
        } else {
            (void)pool_event(id, PoolEvent::reset_failed);
        }
    } else if (const auto* s = std::get_if<mailbox::ScrubDone>(&body)) {
        const auto id = function_id(s->device);
        _deadlines.erase(id);
        if (!pool_event(id, s->result == mailbox::ScrubResult::ok ? PoolEvent::scrub_done
                                                                  : PoolEvent::clean_failed)) {
            ++_stats.inconsistencies;
        }
    } else if (const auto* e = std::get_if<mailbox::VmExited>(&body)) {
        _reports->report(
            proto::VmExitedReport{.vm_id = e->vm_id,
                                  .exit_status = e->exit_status,
                                  .reason = static_cast<proto::ExitReason>(e->reason)});
    } else if (const auto* b = std::get_if<mailbox::BootReleased>(&body)) {
        // The daemon decides whether it is this boot's (helm_daemon.hpp).
        ++_stats.boot_releases;
        _stats.last_boot_release = b->boot_epoch;
        audit(AuditRecord::of(AuditEvent::boot_released).with_count(b->boot_epoch));
    } else if (const auto* p = std::get_if<mailbox::Provisioned>(&body)) {
        ++_stats.provisioned;
        audit(AuditRecord::of(AuditEvent::provisioned).with_count(p->boot_epoch));
        if (_config.on_provisioned) {
            _config.on_provisioned(*p);
        }
    } else if (const auto* v = std::get_if<mailbox::ServiceVmStateEvent>(&body)) {
        // hull-host-agent task 12e: hull's word, as it said it.
        proto::ServiceVmStateReport state{.service = static_cast<proto::ServiceKind>(v->service),
                                          .state = static_cast<proto::ServiceVmState>(v->state),
                                          .restarts = v->restarts,
                                          .drives = v->drives,
                                          .split = v->split,
                                          .cpus = v->cpus,
                                          .memory_mib = v->memory_mib,
                                          .network = {}};
        std::ranges::transform(v->network, state.network.begin(),
                               [](std::byte x) { return static_cast<char>(x); });
        _reports->report(state);
        if (_config.on_service_vm) {
            _config.on_service_vm(*v);
        }
    } else if (const auto* d = std::get_if<mailbox::DriveSanitized>(&body)) {
        // The serial as hardware_identity has it: the NVMe field's spaces
        // are padding.
        std::string_view serial{reinterpret_cast<const char*>(d->serial.data()), d->serial.size()};
        while (!serial.empty() && serial.back() == ' ') {
            serial.remove_suffix(1);
        }
        const bool direct = d->service == mailbox::sanitized_direct_drive;
        _reports->report(proto::DriveSanitizedReport{
            .service =
                direct ? proto::ServiceKind::khold : static_cast<proto::ServiceKind>(d->service),
            .direct = direct,
            .slot = direct ? d->slot : std::uint8_t{0},
            .result = static_cast<proto::ServiceVmSanitize>(d->result),
            .action = d->action,
            .serial = proto::identity_text(serial)});
    } else if (const auto* dd = std::get_if<mailbox::DirectDriveEvent>(&body)) {
        on_direct_drive(*dd);
    } else if (const auto* gs = std::get_if<mailbox::HelmGroupStatusChunk>(&body)) {
        on_helm_group_status(*gs);
    } else if (const auto* ask = std::get_if<mailbox::HandoverAsked>(&body)) {
        ++_stats.handovers_asked;
        if (_config.on_handover_asked) {
            _config.on_handover_asked(*ask);
        }
    } else if (const auto* f = std::get_if<mailbox::HostFault>(&body)) {
        _reports->report(proto::HostFaultReport{
            .code = static_cast<proto::FaultCode>(f->code), .slot = f->slot, .detail = f->detail});
        if (f->code == mailbox::FaultCode::device_lost && port_for(f->slot) != nullptr) {
            // A storage VM's loss carries its reason in the high word; a
            // software board's is a bare wait status.
            if ((f->detail >> 32U) != 0) {
                _storage_vm_slots.insert(f->slot);
            }
            if (_config.on_role_lost) {
                _config.on_role_lost(f->slot);
            }
        }
        if (f->code == mailbox::FaultCode::agent_restarted) {
            ++_stats.agent_restarts;
            // A new agent holds no cell keys: send them all again, from the
            // start of any frame that was part way across.
            _cell_keys_held.clear();
            _cell_key_transfer.reset();
            queue_cell_keys();
        }
        // hull's first message of a boot: it is up, so standing starts may go.
        if (f->code == mailbox::FaultCode::agent_restarted && _standing && !_standing->ready) {
            _standing->ready = true;
            pump();
        }
        if (f->code == mailbox::FaultCode::agent_restarted) {
            // A census that hull never answered: ask the agent now up.
            if (!_unconfirmed.empty() && !_census) {
                _census_needed = true;
            }
            pump();  // the cell keys first
        }
    }
}

auto CommandRouter::claim_sequence(std::uint64_t seq, std::uint16_t command)
    -> proto::CommandStatus {
    if (seq <= _last_seq) {
        ++_stats.refused;
        audit(AuditRecord::of(AuditEvent::command_refused)
                  .with_seq(seq)
                  .with_command(command)
                  .with_status(status_code(mailbox::Status::stale_sequence)));
        return proto::CommandStatus::stale_sequence;
    }
    if (_config.sequence_recorder != nullptr && !_config.sequence_recorder->record(seq)) {
        ++_stats.sequence_record_failures;
        return proto::CommandStatus::internal_error;
    }
    _last_seq = seq;
    audit(AuditRecord::of(AuditEvent::command_received).with_seq(seq).with_command(command));
    return proto::CommandStatus::ok;
}

auto CommandRouter::record_outcome(std::uint64_t seq, std::uint16_t command,
                                   proto::CommandStatus status) -> void {
    audit(AuditRecord::of(AuditEvent::command_outcome)
              .with_seq(seq)
              .with_command(command)
              .with_status(static_cast<std::uint16_t>(status)));
    _reports->report(proto::CommandOutcome{
        .in_reply_to = seq, .command = command, .status = status, .payload = {}});
}

auto CommandRouter::host_reset() -> void {
    // Nothing adopted is left to confirm: every VM goes below.
    _unconfirmed.clear();
    _census_needed = false;
    std::vector<VmId> vms;
    vms.reserve(_vms.size());
    for (const auto& [vm, state] : _vms) {
        vms.push_back(vm);
    }
    for (const auto vm : vms) {
        const auto held = _pool->held_by(vm);
        commit(0, mailbox::DestroyVm{.vm_id = vm, .persist_volumes = true}, Undo{});
        for (const auto id : held) {
            _deadlines.erase(id);
            if (pool_event(id, PoolEvent::device_released)) {
                start_cleaning(id);
            }
        }
        _reports->report(proto::VmExitedReport{
            .vm_id = vm, .exit_status = 0, .reason = proto::ExitReason::vmm_failure});
    }
}

auto CommandRouter::on_map_applied(std::uint32_t vni, std::uint64_t map_version) -> void {
    _networks[vni] = map_version;
    _reports->report(proto::MapApplied{.vni = vni, .map_version = map_version});
}

auto CommandRouter::poll() -> void {
    const auto t = now();
    if (_in_flight && t >= _in_flight->deadline &&
        mailbox::is_helm_command(mailbox::type_of(_in_flight->body))) {
        auto done = std::move(*_in_flight);
        _in_flight.reset();
        ++_stats.timed_out;
        if (std::holds_alternative<mailbox::CellKeyChunk>(done.body)) {
            on_cell_key_response(done, mailbox::Status::timed_out);
            pump();
        } else if (std::holds_alternative<mailbox::HostPowerRelay>(done.body)) {
            on_power_response(mailbox::Status::timed_out);
            pump();
        } else if (std::holds_alternative<mailbox::HelmDiskBoot>(done.body)) {
            on_disk_boot_response(mailbox::Status::timed_out, {});
            pump();
        } else if (std::holds_alternative<mailbox::VmCensus>(done.body)) {
            on_census_response(mailbox::Status::timed_out, {});
            pump();
        } else if (std::holds_alternative<mailbox::IScsiBoot>(done.body)) {
            on_iscsi_boot_response(mailbox::Status::timed_out);
            pump();
        } else if (std::holds_alternative<mailbox::HelmHandover>(done.body) ||
                   std::holds_alternative<mailbox::HelmGroupRelay>(done.body)) {
            on_relay_response(mailbox::Status::timed_out);
            pump();
        } else {
            on_standing_response(std::move(done), mailbox::Status::timed_out);
        }
    }
    if (_standing && !_standing->ready && t >= _standing->ready_deadline) {
        // hull never came up: the controller takes over (cold-start 4.4).
        _standing->ready = true;
        end_standing_round(mailbox::Status::timed_out);
    }
    if (_in_flight && t >= _in_flight->deadline) {
        const auto seq = _in_flight->seq;
        const auto command = mailbox::type_of(_in_flight->body);
        _in_flight.reset();
        ++_stats.timed_out;
        _timed_out.insert(seq);
        while (_timed_out.size() > _config.outcome_history) {
            _timed_out.erase(_timed_out.begin());
        }
        audit(AuditRecord::of(AuditEvent::command_timed_out)
                  .with_seq(seq)
                  .with_command(command_code(command)));
        finish(seq, command, mailbox::Status::timed_out);
        pump();
    }
    if (_standing) {
        pump();  // the next standing step, a due retry, or the held envelopes
    }
    poll_ejects(t);
    poll_conversions(t);
    for (auto it = _deadlines.begin(); it != _deadlines.end();) {
        if (t < it->second) {
            ++it;
            continue;
        }
        const auto id = it->first;
        it = _deadlines.erase(it);
        (void)pool_event(id, PoolEvent::timed_out);
    }
}

// ---- pool ------------------------------------------------------------------

auto CommandRouter::pool_event(FunctionId id, PoolEvent event) -> bool {
    const auto before = _pool->find(id);
    if (!before || !_pool->apply(id, event)) {
        return false;
    }
    report_transition(id, before->state, *_pool->find(id), before->owner);
    return true;
}

auto CommandRouter::release(FunctionId id, VmId vm, std::chrono::milliseconds grace) -> bool {
    const auto before = _pool->find(id);
    if (!before || !_pool->release(id, vm)) {
        return false;
    }
    report_transition(id, before->state, *_pool->find(id), vm);
    _deadlines[id] = now() + _config.release_timeout + grace;
    _ejecting.erase(id);  // detached: cleaning clears the request on the role
    return true;
}

auto CommandRouter::start_cleaning(FunctionId id) -> void {
    const auto info = _pool->find(id);
    if (!info || info->state != FunctionState::cleaning) {
        return;
    }
    if (is_gpu(info->type)) {
        // GPU memory is scrubbed through hull (scrubber or manager VM);
        // SCRUB_DONE finishes it.
        _deadlines[id] = now() + _config.clean_timeout;
        return;
    }
    if (info->type == FunctionType::nvme_drive) {
        // hull sanitized it and checked its firmware before it said ready
        // or sent DEVICE_RELEASED ok (storage-vm-nvme Requirement 20.3);
        // a drive still sanitizing waits here for hull's ready.
        const auto hull = _direct_drives.find(id);
        if (hull != _direct_drives.end() &&
            hull->second.state == mailbox::DirectDriveState::ready) {
            (void)pool_event(id, PoolEvent::clean_done);
        } else if (hull != _direct_drives.end() &&
                   hull->second.state == mailbox::DirectDriveState::held) {
            (void)pool_event(id, PoolEvent::clean_failed);
        }
        return;
    }
    auto* port = port_for(slot_of(id));
    if (port == nullptr) {
        (void)pool_event(id, PoolEvent::clean_failed);
        return;
    }
    const auto ok =
        port->clean_function({.fn = function_number_of(id), .action = cleaning_action(info->type)});
    if (info->type == FunctionType::blk_fn) {
        audit(AuditRecord::of(AuditEvent::volume_key_dropped).with_function(id));
    }
    if (ok) {
        (void)pool_event(id, PoolEvent::clean_done);
    } else {
        (void)pool_event(id, ok.error().code == LinkErrc::timed_out ? PoolEvent::timed_out
                                                                    : PoolEvent::clean_failed);
    }
}

auto CommandRouter::on_helm_group_status(const mailbox::HelmGroupStatusChunk& c) -> void {
    // hull sends a body's pieces back to back, offset 0 first; a piece
    // that does not follow on drops what came before (a new connection
    // starts again at offset 0).
    if (c.offset == 0) {
        _group_status.clear();
        _group_status_total = c.total;
    } else if (c.total != _group_status_total || c.offset != _group_status.size()) {
        _group_status.clear();
        ++_stats.helm_group_status_dropped;
        return;
    }
    const auto piece = c.chunk_bytes();
    _group_status.insert(_group_status.end(), piece.begin(), piece.end());
    if (_group_status.size() < _group_status_total) {
        return;
    }
    // hull's word, as it said it: helm adds only its own report header.
    auto status = proto::decode_helm_group_status_body(_group_status);
    _group_status.clear();
    if (!status) {
        ++_stats.helm_group_status_dropped;
        return;
    }
    ++_stats.helm_group_statuses;
    _reports->report(std::move(*status));
}

auto CommandRouter::on_direct_drive(const mailbox::DirectDriveEvent& e) -> void {
    using mailbox::DirectDriveState;
    const auto id = make_function_id(e.slot, e.function);
    // A drive is hull's, never a role's: a slot with a port is not one.
    if (port_for(e.slot) != nullptr) {
        ++_stats.inconsistencies;
        return;
    }
    const auto before = _direct_drives.find(id);
    const bool changed = before == _direct_drives.end() || before->second != e;
    _direct_drives[id] = e;
    if (!_pool->find(id)) {
        if (!_pool->add(id, FunctionType::nvme_drive)) {
            ++_stats.inconsistencies;
            return;
        }
    }
    const auto info = _pool->find(id);
    if (info && info->state == FunctionState::cleaning &&
        (e.state == DirectDriveState::ready || e.state == DirectDriveState::held)) {
        start_cleaning(id);
    }
    if (changed) {
        report_direct_capacity(e.slot);
        if (_config.on_direct_drive) {
            _config.on_direct_drive(e);
        }
    }
}

auto CommandRouter::report_direct_capacity(std::uint8_t slot) -> void {
    proto::Capacity c{.slot = slot, .link_mbps = 0, .drives = {}, .storage_vm = std::nullopt};
    for (const auto& [id, e] : _direct_drives) {
        if (e.slot != slot || e.function > 0xFF) {
            continue;
        }
        const bool held = e.state == mailbox::DirectDriveState::held;
        const bool used = e.state == mailbox::DirectDriveState::in_use;
        c.drives.push_back(
            proto::DriveCapacity{.drive = static_cast<std::uint8_t>(e.function),
                                 .state = held ? proto::DriveState::failed : proto::DriveState::ok,
                                 .critical_warning = 0,
                                 .capacity_bytes = e.size_bytes,
                                 .allocated_bytes = used ? e.size_bytes : 0,
                                 .reserved_bytes = 0,
                                 .read_iops = 0,
                                 .write_iops = 0,
                                 .read_mib_per_s = 0,
                                 .write_mib_per_s = 0,
                                 .replicas = 0});
    }
    _reports->report(c);
}

auto CommandRouter::report_transition(FunctionId id, FunctionState from, const FunctionInfo& after,
                                      std::optional<VmId> vm) -> void {
    _reports->report(proto::PoolStateChange{.slot = slot_of(id),
                                            .type = to_proto(after.type),
                                            .function = function_number_of(id),
                                            .from = to_proto(from),
                                            .to = to_proto(after.state),
                                            .owner_vm = vm.value_or(after.owner.value_or(0))});
}

// ---- status ----------------------------------------------------------------

auto CommandRouter::inventory() const -> proto::Inventory {
    proto::Inventory inv;
    inv.last_command_seq = _last_seq;
    bool faulted = false;
    for (const auto& f : _pool->all()) {
        faulted = faulted || f.state == FunctionState::faulted;
        inv.functions.push_back({.slot = slot_of(f.id),
                                 .type = to_proto(f.type),
                                 .function = function_number_of(f.id),
                                 .state = to_proto(f.state),
                                 .owner_vm = f.owner.value_or(0)});
    }
    inv.health = faulted ? proto::Health::degraded : proto::Health::ok;
    for (const auto& [id, vm] : _vms) {
        inv.vms.push_back({.vm_id = id, .vcpus = vm.vcpus, .memory_mib = vm.memory_mib});
    }
    for (const auto& [id, volume] : _volumes) {
        inv.volumes.push_back(
            {.volume_id = id, .owner_vm = volume.owner, .size_gib = volume.size_gib});
    }
    for (const auto& [vni, version] : _networks) {
        inv.networks.push_back({.vni = vni, .map_version = version});
    }
    return inv;
}

}  // namespace ak::helm
