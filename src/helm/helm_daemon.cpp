// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/helm_daemon.hpp"

#include <algorithm>
#include <memory>
#include <string>
#include <utility>

namespace ak::helm {

namespace {

auto sequencer_config(const DaemonConfig& config) -> SequencerConfig {
    auto seq = config.sequencer;
    seq.slots.clear();
    for (const auto& s : config.slots) {
        seq.slots.push_back(s.slot);
    }
    return seq;
}

auto disconnected() -> std::unexpected<LinkError> {
    return std::unexpected(LinkError{.code = LinkErrc::disconnected});
}

[[nodiscard]] auto nonzero(const oar::Vtep& v) -> bool {
    return std::ranges::any_of(v, [](std::byte b) { return b != std::byte{0}; });
}

// The reports a hold role may send.
[[nodiscard]] auto hold_kind(const proto::ReportBody& body) -> bool {
    return std::holds_alternative<proto::ReplicaStatus>(body) ||
           std::holds_alternative<proto::VolumeFault>(body) ||
           std::holds_alternative<proto::DemotionConfirmed>(body) ||
           std::holds_alternative<proto::OpOutcome>(body) ||
           std::holds_alternative<proto::SnapshotProgress>(body);
}

// What a khold role reports (kythira khold-block-service design "Running
// on antikythera"): its stripe groups, drives and link, the faults its
// groups saw, and faults on the volumes it serves.
[[nodiscard]] auto khold_kind(const proto::ReportBody& body) -> bool {
    return std::holds_alternative<proto::GroupStatus>(body) ||
           std::holds_alternative<proto::Capacity>(body) ||
           std::holds_alternative<proto::GroupFault>(body) ||
           std::holds_alternative<proto::VolumeFault>(body);
}

// Whether `server` is a member of one of the layout's stripe groups or one
// of its gateways (it keeps replicas or translates for initiators), and
// whether one of its attachments names `server` (it hosts an initiator).
struct LayoutRoles {
    bool member{false};
    bool attached{false};
};

[[nodiscard]] auto layout_roles(const proto::VolumeLayout& l, std::uint64_t server) -> LayoutRoles {
    const auto in_group = [&](const proto::StripeGroup& g) {
        return std::ranges::any_of(
            g.members, [&](const proto::LayoutMember& m) { return m.server_id == server; });
    };
    return {.member = std::ranges::any_of(l.groups, in_group) ||
                      std::ranges::any_of(
                          l.gateways,
                          [&](const proto::LayoutGateway& g) { return g.server_id == server; }),
            .attached = std::ranges::any_of(l.attachments, [&](const proto::VolumeAttachment& a) {
                return a.server_id == server;
            })};
}

// What a blk role reports: its initiators' faults (kythira
// khold-block-service Requirement 9.9).
[[nodiscard]] auto blk_kind(const proto::ReportBody& body) -> bool {
    return std::holds_alternative<proto::VolumeFault>(body) ||
           std::holds_alternative<proto::AttachmentStatus>(body);
}

// Reports taken from one role per pass, so a chatty role cannot hold the loop.
constexpr std::size_t max_reports_per_pass = 64;

}  // namespace

// ---- SlotPort ---------------------------------------------------------------

auto HelmDaemon::SlotPort::prepare_function(const oar::PrepareFunction& request)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    if (const auto* nic = std::get_if<oar::NicConfig>(&request.config)) {
        // The record first, so the role can answer the guest's first
        // metadata request (Requirement 12.1).
        _daemon->plug_metadata(*_slot, request.fn, nic->nic_id);
    }
    auto prepared = _slot->link->prepare_function(request);
    if (prepared) {
        _daemon->storage_nic_prepared(*_slot, request);
    }
    return prepared;
}

auto HelmDaemon::SlotPort::clean_function(const oar::CleanFunction& request)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    auto cleaned = _slot->link->clean_function(request);
    // Cleaned or not, the function no longer serves its VM.
    _daemon->storage_nic_cleaned(_slot->number, request.fn);
    if (cleaned && request.action == CleaningAction::reset_nic_vf) {
        _daemon->unplug_metadata(_slot->number, request.fn);
        // A detached NIC's final group meter waits in the role: read it on
        // the next pass, not at the next interval (Requirement 11.2).
        _daemon->_groups.nic_detached();
        _daemon->_security_usage.nic_detached();
    }
    return cleaned;
}

auto HelmDaemon::SlotPort::deliver_key(oar::FunctionNumber fn, VolumeId volume, ScopedKey key,
                                       std::optional<ScopedKey> image_key)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();  // the keys are wiped as they go out of scope
    }
    return _slot->link->deliver_key(fn, volume, std::move(key), std::move(image_key));
}

auto HelmDaemon::SlotPort::drop_key(const oar::DropKey& request) -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->drop_key(request);
}

auto HelmDaemon::SlotPort::create_volume(const oar::CreateVolume& request)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->create_volume(request);
}

auto HelmDaemon::SlotPort::delete_volume(const oar::DeleteVolume& request)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->delete_volume(request);
}

auto HelmDaemon::SlotPort::rewrap_volume(const oar::RewrapVolume& request)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->rewrap_volume(request);
}

auto HelmDaemon::SlotPort::replica_config(std::span<const std::byte> frame)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->replica_config(frame);
}

auto HelmDaemon::SlotPort::group_policy(std::span<const std::byte> frame)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->group_policy(frame);
}

auto HelmDaemon::SlotPort::group_usage() -> std::expected<std::vector<oar::UsageEntry>, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->group_usage();
}

auto HelmDaemon::SlotPort::security_usage()
    -> std::expected<std::vector<oar::SecurityUsageEntry>, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->security_usage();
}

auto HelmDaemon::SlotPort::edge_mapping(std::span<const std::byte> frame)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->edge_mapping(frame);
}

auto HelmDaemon::SlotPort::edge_status() -> std::expected<oar::EdgeStatus, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->edge_status();
}

auto HelmDaemon::SlotPort::edge_usage()
    -> std::expected<std::vector<proto::EdgeUsageEntry>, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->edge_usage();
}

auto HelmDaemon::SlotPort::stream_status() -> std::expected<proto::StreamStatus, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->stream_status();
}

auto HelmDaemon::SlotPort::nat_usage() -> std::expected<proto::NatUsage, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->nat_usage();
}

auto HelmDaemon::SlotPort::group_members(std::span<const std::byte> frame)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->group_members(frame);
}

auto HelmDaemon::SlotPort::group_membership(std::optional<std::uint32_t> since)
    -> std::expected<std::optional<OarLink::Memberships>, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->group_membership(since);
}

auto HelmDaemon::SlotPort::target_access(const oar::TargetAccess& access)
    -> std::expected<void, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->target_access(access);
}

auto HelmDaemon::SlotPort::eject(const oar::Eject& request)
    -> std::expected<oar::EjectState, LinkError> {
    if (!_slot->link) {
        return disconnected();
    }
    return _slot->link->eject(request);
}

auto HelmDaemon::SlotPort::copy_volume(const oar::CopyVolume& request,
                                       std::optional<ScopedKey> local_key,
                                       std::optional<ScopedKey> network_key)
    -> std::expected<oar::CopyAnswer, LinkError> {
    if (!_slot->link) {
        return disconnected();  // the keys are wiped as they go out of scope
    }
    return _slot->link->copy_volume(request, std::move(local_key), std::move(network_key));
}

// ---- HelmDaemon ---------------------------------------------------------------

HelmDaemon::HelmDaemon(DaemonConfig config, KeyStore& keys, AuditLog& audit, HostPort& host,
                       Backplane& backplane, SidebandConnector connect, ReportOut reports)
    : _config{std::move(config)},
      _keys{&keys},
      _connect{std::move(connect)},
      _reports{std::move(reports)},
      _router{[this] {
                  auto router = _config.router;
                  router.on_role_lost = [this](std::uint8_t slot) { on_role_lost(slot); };
                  router.on_storage_ports = [this](VmId vm, std::uint8_t ports) {
                      set_storage_ports(vm, ports);
                  };
                  router.on_storage_logins = [this](VmId vm, std::vector<GuestLogin> logins) {
                      set_storage_logins(vm, std::move(logins));
                  };
                  router.on_service_vm = [this](const mailbox::ServiceVmStateEvent& e) {
                      if (_config.identity != nullptr) {
                          _config.identity->set_service_vm(e.service, e.split);
                      }
                  };
                  router.on_direct_drive = [this](const mailbox::DirectDriveEvent& e) {
                      if (_config.identity != nullptr) {
                          _config.identity->set_direct_drive(e.slot, e.function);
                      }
                  };
                  router.on_handover_asked = [this](const mailbox::HandoverAsked& a) {
                      on_handover_asked(a);
                  };
                  return router;
              }(),
              _pool,
              keys,
              host,
              *this,
              audit},
      _sequencer{sequencer_config(_config), backplane, *this},
      _keyring{[se = &keys.secure_element(), server = _config.router.server_id](
                   std::uint8_t slot, std::uint32_t epoch,
                   std::span<std::byte, oar::tunnel_key_size> out) {
                   return se->derive_vtep_key(server, slot, epoch, out).has_value();
               },
               _config.key_epochs},
      _groups{{.interval = _config.group_usage_interval,
               .membership_interval = _config.membership_interval,
               .clock = _config.clock},
              *this},
      _security_usage{{.interval = _config.group_usage_interval, .clock = _config.clock}, *this},
      _nat_usage{{.interval = _config.nat_usage_interval, .clock = _config.clock}, *this},
      _stream_status{{.interval = _config.stream_status_interval, .clock = _config.clock}, *this},
      _edges{{.status_interval = _config.edge_status_interval,
              .usage_interval = _config.edge_usage_interval,
              .max_delta_bytes = _config.edge_delta_bytes,
              .clock = _config.clock},
             *this} {
    for (const auto& s : _config.slots) {
        _slots.try_emplace(s.slot, std::make_unique<SlotState>(s.slot, s.link, *this));
    }
    _next_check = now() + _config.check_interval;
    _next_reports = now();
    _next_identity = now();
    _snapshot = _router.inventory();
    if (_config.boot_cache) {
        _boot_cache = _config.boot_cache();
    }
    if (_config.card_status) {
        auto c = *_config.card_status;
        if (!c.clock) {
            c.clock = [this] { return now(); };
        }
        if (!c.slots && _config.card_updater != nullptr) {
            c.slots = [u = _config.card_updater] { return u->status(); };
        }
        _card_status.emplace(std::move(c), *this);
    }
    if (_config.disk_boot != nullptr) {
        _config.disk_boot->set_post([this](const mailbox::HelmDiskBoot& request) {
            _router.relay_helm_disk_boot(
                request,
                [this](mailbox::Status st, const std::optional<mailbox::HelmDiskBootState>& state) {
                    on_disk_boot(st, state, false);
                });
            return true;
        });
    }
}

HelmDaemon::~HelmDaemon() = default;

// The helm disk's boot entries are hull's to read (task 5b). The first
// answer boots the updater; until then helm asks again every few seconds
// (hull may not have attached yet).
auto HelmDaemon::read_disk_boot() -> void {
    if (_config.disk_boot == nullptr || _config.disk_boot->known() || _disk_read_pending) {
        return;
    }
    constexpr std::chrono::seconds retry{5};
    if (_disk_read_at && now() - *_disk_read_at < retry) {
        return;
    }
    _disk_read_at = now();
    _disk_read_pending = true;
    _router.relay_helm_disk_boot(
        {.op = mailbox::HelmDiskBootOp::read, .slot = 0},
        [this](mailbox::Status st, const std::optional<mailbox::HelmDiskBootState>& state) {
            on_disk_boot(st, state, true);
        });
}

auto HelmDaemon::on_disk_boot(mailbox::Status status,
                              const std::optional<mailbox::HelmDiskBootState>& state, bool read)
    -> void {
    if (read) {
        _disk_read_pending = false;
    }
#if !AK_CARDLESS_HOSTS
    // No helm disk in this build: disk_boot stays null, so nothing posts
    // or reads one (cardless-host-option Requirement 2.2).
    (void)status;
    (void)state;
#else
    const bool was_known = _config.disk_boot->known();
    _config.disk_boot->answered(status, state);
    keep_boot_order();
    if (was_known || !_config.disk_boot->known() || _config.helm_disk == nullptr) {
        return;
    }
    if (!_config.helm_disk->boot(now())) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.helm_disk_unread;
        return;
    }
    apply_helm_disk();  // an assignment that arrived first
#endif
}

// The BMC's copy of the boot order follows hull's entries: the primary
// slot's entry first, then the other's. Only a change of primary is sent
// (a failure is tried again on hull's next answer).
auto HelmDaemon::keep_boot_order() -> void {
#if AK_CARDLESS_HOSTS
    const auto& state = _config.disk_boot->state();
    if (_config.boot_order == nullptr || !state || state->primary == _boot_order_primary) {
        return;
    }
    const bool a = state->primary == std::to_underlying(proto::CardSlot::a);
    const std::array<std::string_view, 2> first{a ? helm_entry_a : helm_entry_b,
                                                a ? helm_entry_b : helm_entry_a};
    const auto put = _config.boot_order->put_first(first);
    const std::scoped_lock lock{_inbox_mutex};
    if (!put) {
        ++_stats.boot_orders_failed;
        return;
    }
    _boot_order_primary = state->primary;
    ++(*put ? _stats.boot_orders_set : _stats.boot_orders_current);
#endif
}

// Both images of the pair are needed before anything is written: a slot
// holds a hull UKI and the helm guest image it starts, never one alone.
auto HelmDaemon::apply_helm_disk() -> void {
#if AK_CARDLESS_HOSTS
    if (_config.helm_disk == nullptr || _config.helm_guest_images == nullptr ||
        _config.boot_images == nullptr || !_config.boot_images->current() ||
        !_config.helm_guest_images->current()) {
        return;
    }
    // The storage VM image, when the controller has given this host one,
    // goes into the same slot (storage-vm-nvme task 6).
    const bool storage_vm =
        _config.storage_vm_images != nullptr && _config.storage_vm_images->current();
    SlotDescriptors set{.hull = _config.boot_images->descriptor(),
                        .guest = _config.helm_guest_images->descriptor(),
                        .storage_vm = storage_vm ? _config.storage_vm_images->descriptor()
                                                 : std::span<const std::byte>{}};
    // And each service VM image a storage host has been given (task 12e-2).
    for (std::size_t i = 0; i < set.service_vm.size(); ++i) {
        const auto* keeper = _config.service_vm_images.at(i);
        if (keeper != nullptr && keeper->current()) {
            set.service_vm.at(i) = keeper->descriptor();
        }
    }
    const auto r = _config.helm_disk->apply(
        set, objstore::ObjectStore::Clock::now() + _config.card_fetch_timeout);
    if (r == DiskUpdateResult::not_booted) {
        return;  // applied once hull's entries arrive
    }
    const bool ok = r == DiskUpdateResult::written || r == DiskUpdateResult::rearmed ||
                    r == DiskUpdateResult::current;
    const std::scoped_lock lock{_inbox_mutex};
    ++(ok ? _stats.helm_disk_images : _stats.helm_disk_images_refused);
#endif
}

auto HelmDaemon::on_handover_asked(const mailbox::HandoverAsked& ask) -> void {
    if (ask.op == mailbox::HandoverAsk::send_image) {
        // Only the image the controller assigned (and the image key
        // signed): hull checks it again, but helm sends nothing else.
        const auto descriptor = _config.helm_guest_images != nullptr
                                    ? _config.helm_guest_images->descriptor()
                                    : std::span<const std::byte>{};
        const auto image = proto::decode_host_image(descriptor);
        const bool known = image && image->digest == ask.image && _config.stream_helm_image;
        if (known) {
            _config.stream_helm_image({descriptor.begin(), descriptor.end()});
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++(known ? _stats.helm_images_streamed : _stats.helm_images_unknown);
        return;
    }
    if (!_config.before_handover) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.handovers_refused;
        return;
    }
    // What a restart in place would lose goes out first; hull stops this
    // guest once it has the word.
    _config.before_handover();
    _router.relay_helm_handover(
        mailbox::HelmHandover{.image = ask.image}, [this](mailbox::Status status) {
            const std::scoped_lock lock{_inbox_mutex};
            ++(status == mailbox::Status::ok ? _stats.handovers : _stats.handovers_refused);
        });
}

auto HelmDaemon::now() const -> Clock::time_point {
    return _config.clock ? _config.clock() : Clock::now();
}

auto HelmDaemon::boot() -> BootResult {
    _boot_at.reset();
    _booted = true;
    if (_helm_group.empty()) {
        load_helm_group();  // kvm: the group kept before this restart
    }
    // The boot function is filled before the host can read it
    // (cold-start Requirement 2.1); with no image the host stays held.
    if (_config.enrollment != nullptr && _config.enrollment->enrolled() && !enrolled() &&
        !_mismatch_reported) {
        // Requirement 2.4: enrolled as another server than configured.
        report(proto::HostFaultReport{.code = proto::FaultCode::server_id_mismatch,
                                      .slot = 0xFF,
                                      .detail = _config.enrollment->server_id()});
        _mismatch_reported = true;
    }
    if (_config.card_updater != nullptr && !_card_reported && !_config.card_updater->boot(now())) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.card_slots_unread;
    }
    if (_config.card_gate != nullptr && !_card_reported) {
        // Requirement 1.4: on every card boot, which is every helm start.
        for (const auto& fault : _config.card_gate->faults()) {
            report(fault);
        }
        if (_config.card_gate->firmware) {
            // The names (Requirement 3.2), matching or not, so the
            // controller sees the policy checked on this card boot.
            report(_config.card_gate->firmware->report());
        }
        _card_reported = true;
    }
    // A card that does not serve keeps the host parked (Requirements 1.1
    // and 2.2): the boot function is never filled and the host never
    // released.
    const bool release = enrolled() && !_decommission && !_decommissioned && card_serves() &&
                         (_config.host_booter == nullptr || fill_boot_function(std::nullopt));
    auto result = _sequencer.boot(release);
    if (result.host_released && !_resumed) {
        watch_host_start();
    }
    publish();
    return result;
}

auto HelmDaemon::fill_boot_function(const std::optional<proto::ImageDigest>& failed) -> bool {
    if (!failed && _config.resume_host_boot && !_resume_tried) {
        _resume_tried = true;
        if (auto resumed = _config.host_booter->resume()) {
            // Shown as on any release: helm does not know whether hull
            // hid it, and the host's next reset must find it.
            _host_boot = *resumed;
            _resumed = true;
            show_boot_function();
            {
                const std::scoped_lock lock{_inbox_mutex};
                ++_stats.host_boots_resumed;
            }
            if (_config.on_host_boot) {
                _config.on_host_boot(std::expected<HostBoot, HostBootFailure>{*resumed});
            }
            return true;
        }
    }
    auto prepared = _config.host_booter->prepare(failed);
    if (prepared) {
        _host_boot = *prepared;
        show_boot_function();
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++(prepared ? _stats.host_boots : _stats.host_boots_failed);
    }
    if (_config.on_host_boot) {
        _config.on_host_boot(prepared);
    }
    return prepared.has_value();
}

auto HelmDaemon::show_boot_function() -> void {
    auto* control = _config.boot_function_control;
    if (control == nullptr) {
        return;
    }
    // Always, not only when hidden: after a helm restart the function's
    // state is not known, and the host must find it on this release.
    const bool shown = control->set_presented(true);
    if (shown) {
        _boot_hidden = false;
    }
    const std::scoped_lock lock{_inbox_mutex};
    if (!shown) {
        ++_stats.boot_function_failures;
    }
}

auto HelmDaemon::check_boot_release() -> void {
    auto* control = _config.boot_function_control;
    const auto& router = _router.stats();
    if (router.boot_releases != _boot_releases_seen) {
        _boot_releases_seen = router.boot_releases;
        // Only the release of the boot helm filled the function for: an
        // agent restarted under an older epoch, or a host helm has since
        // held, must not hide the function the next boot needs.
        const bool ours = _host_boot && _sequencer.host_released() &&
                          router.last_boot_release == _host_boot->provisioning.boot_epoch;
        bool hidden = false;
        bool failed = false;
        if (ours && control != nullptr && !_boot_hidden) {
            hidden = control->set_presented(false);
            failed = !hidden;
            _boot_hidden = hidden;
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++(ours ? _stats.boot_releases : _stats.boot_releases_stale);
        _stats.boot_functions_hidden += hidden ? 1U : 0U;
        _stats.boot_function_failures += failed ? 1U : 0U;
    }
    if (control == nullptr) {
        return;
    }
    // A host that reset on its own is back in its firmware, which boots
    // from this function: show it again.
    const auto resets = control->host_resets();
    if (!_host_resets_seen) {
        _host_resets_seen = resets;
        return;
    }
    if (resets == *_host_resets_seen) {
        return;
    }
    _host_resets_seen = resets;
    if (!_boot_hidden) {
        return;
    }
    const bool shown = control->set_presented(true);
    _boot_hidden = !shown;
    const std::scoped_lock lock{_inbox_mutex};
    ++(shown ? _stats.boot_functions_reshown : _stats.boot_function_failures);
}

auto HelmDaemon::watch_host_start() -> void {
    if (_config.host_booter == nullptr || _config.host_start_timeout.count() <= 0) {
        return;
    }
    _restarts_at_release = _router.stats().agent_restarts;
    _start_deadline = now() + _config.host_start_timeout;
}

auto HelmDaemon::check_host_start() -> void {
    if (!_start_deadline) {
        return;
    }
    if (_router.stats().agent_restarts > _restarts_at_release) {
        _start_deadline.reset();
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.host_starts;
        return;
    }
    if (now() < *_start_deadline) {
        return;
    }
    _start_deadline.reset();
    // Requirement 2.4: once per helm boot, then the controller decides.
    // Rebooting onto the image that just failed would only fail again.
    if (_fallback_used || !_host_boot) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.host_start_timeouts;
        return;
    }
    _fallback_used = true;
    if (!fill_boot_function(_host_boot->digest)) {
        return;  // nothing else to boot: the host keeps running what it has
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.host_fallbacks;
    }
    if (_sequencer.restart_host()) {
        watch_host_start();
    }
}

auto HelmDaemon::expect_standing(StandingRoundDone done) -> bool {
    if (_config.standing_set == nullptr || _config.standing_set->pinned() == 0) {
        return false;
    }
    seed_standing(*_config.standing_set->current());
    _router.expect_standing(_config.standing_set->frame(), *_config.standing_set->current(),
                            std::move(done));
    return _router.standing();
}

auto HelmDaemon::schedule_boot(Clock::time_point at) -> void {
    if (!_booted) {
        _boot_at = at;
    }
}

auto HelmDaemon::set_host_power_override(HostPowerOverride override_) -> void {
    _host_override = override_;
}

auto HelmDaemon::boot_if_due() -> void {
    if (!_boot_at || _decommissioned) {
        return;
    }
    if (_decommission) {
        // Resumed: the storage roles are needed now, not after the
        // power-on wait, and the host stays held (boot() sees to it).
        const auto result = boot();
        if (_config.on_boot) {
            _config.on_boot(result);
        }
        return;
    }
    if (_host_override == HostPowerOverride::hold) {
        return;
    }
    if (_host_override == HostPowerOverride::on || now() >= *_boot_at) {
        const auto result = boot();
        if (_config.on_boot) {
            _config.on_boot(result);
        }
    }
}

auto HelmDaemon::apply_host_firmware(const proto::HostFirmwareApply& order,
                                     std::span<const std::byte> frame) -> proto::CommandStatus {
    constexpr auto command = proto::link_record_command(proto::RecordType::host_firmware_apply);
    const auto answer = [&](proto::CommandStatus status) {
        _router.record_outcome(order.seq, command, status);
        return status;
    };
    if (_config.controller_keys == nullptr || frame.size() != proto::host_firmware_apply_size ||
        !_config.controller_keys->verify(proto::host_lifecycle_signed_bytes(frame), order.signature,
                                         order.key_id)) {
        return answer(proto::CommandStatus::bad_signature);
    }
    if (const auto claimed = _router.claim_sequence(order.seq, command);
        claimed != proto::CommandStatus::ok) {
        return answer(claimed);
    }
    const auto* gate = _config.card_gate;
    if (_config.host_bios == nullptr || _config.firmware_policy == nullptr || gate == nullptr ||
        !gate->firmware) {
        return answer(proto::CommandStatus::unsupported);
    }
    // At enrollment only (design "Parked host"): a running server's BIOS
    // is never changed from the controller, so a stolen controller key
    // cannot quietly re-open a server's boot order.
    if (!_config.firmware_apply_open || order.model != _config.firmware_policy->model) {
        return answer(proto::CommandStatus::conflict);
    }
    auto staged =
        stage_host_firmware(*_config.host_bios, *_config.firmware_policy, *gate->firmware);
    if (!staged) {
        return answer(proto::CommandStatus::internal_error);
    }
    report(*staged);
    return answer(proto::CommandStatus::ok);
}

auto HelmDaemon::apply_host_power(const proto::HostPower& order, std::span<const std::byte> frame)
    -> proto::CommandStatus {
    constexpr auto command = proto::link_record_command(proto::RecordType::host_power);
    const auto answer = [&](proto::CommandStatus status) {
        _router.record_outcome(order.seq, command, status);
        return status;
    };
    // helm verifies it itself: helm is the one that acts (Requirement 3.1).
    if (_config.controller_keys == nullptr || frame.size() != proto::host_power_size ||
        !_config.controller_keys->verify(proto::host_lifecycle_signed_bytes(frame), order.signature,
                                         order.key_id)) {
        return answer(proto::CommandStatus::bad_signature);
    }
    if (const auto claimed = _router.claim_sequence(order.seq, command);
        claimed != proto::CommandStatus::ok) {
        return answer(claimed);
    }
    // Requirement 3.2: running VMs die with the host unless the
    // controller says it means it.
    if (order.action != proto::HostPowerAction::on && _router.vm_count() > 0 && !order.force) {
        return answer(proto::CommandStatus::conflict);
    }
    if (_config.relay_host_power) {
        return relay_host_power(order, frame);
    }
    if (_config.card_gate != nullptr) {
        if (order.action == proto::HostPowerAction::off && _config.card_power != nullptr) {
            // Requirement 3.4: the outcome and the store go before the
            // power, because helm stops with the card.
            (void)answer(proto::CommandStatus::ok);
            card_power_off(order.force);
            return proto::CommandStatus::ok;
        }
        return answer(card_host_power(order));
    }
    switch (order.action) {
        case proto::HostPowerAction::on:
            return answer(power_host_on());
        case proto::HostPowerAction::hold:
            // Kept until an `on`: a pending boot powers the slots but does
            // not release the host.
            _host_override = HostPowerOverride::hold;
            if (_sequencer.host_released()) {
                _sequencer.hold_host();
                _start_deadline.reset();
                _router.host_reset();
            }
            return answer(proto::CommandStatus::ok);
        case proto::HostPowerAction::off:
            // The host and the slots: the next `on` boots from scratch,
            // slots first (Requirement 3.3).
            _boot_at.reset();
            _host_override = HostPowerOverride::none;
            if (_booted) {
                _start_deadline.reset();
                _router.host_reset();
                shutdown();
                _booted = false;
            }
            return answer(proto::CommandStatus::ok);
        case proto::HostPowerAction::cycle:
            if (!_booted || !_sequencer.host_released()) {
                return answer(power_host_on());
            }
            _start_deadline.reset();
            _router.host_reset();
            // A reboot is a new boot: a fresh epoch and frame, the image
            // chosen again, and its own fallback.
            _fallback_used = false;
            if (_config.host_booter != nullptr && !fill_boot_function(std::nullopt)) {
                _sequencer.hold_host();
                return answer(proto::CommandStatus::internal_error);
            }
            if (!_sequencer.restart_host()) {
                return answer(proto::CommandStatus::internal_error);
            }
            watch_host_start();
            return answer(proto::CommandStatus::ok);
    }
    return answer(proto::CommandStatus::malformed);
}

auto HelmDaemon::card_host_power(const proto::HostPower& order) -> proto::CommandStatus {
    auto* bmc = _config.card_power;
    switch (order.action) {
        case proto::HostPowerAction::on:
            // helm is running, so the host is on: powering it on from off
            // is kythira metal's redfish driver's (bluefield2-control-card
            // Requirement 3.3).
            return proto::CommandStatus::use_redfish_driver;
        case proto::HostPowerAction::hold:
            _host_override = HostPowerOverride::hold;
            if (_sequencer.host_released()) {
                _sequencer.hold_host();
                _start_deadline.reset();
                _router.host_reset();
                // Out of whatever it runs and into its firmware, which
                // finds no boot from helm and waits: parked.
                if (bmc != nullptr && !bmc->restart()) {
                    return proto::CommandStatus::internal_error;
                }
            }
            return proto::CommandStatus::ok;
        case proto::HostPowerAction::cycle:
            if (bmc == nullptr) {
                return proto::CommandStatus::unsupported;
            }
            _start_deadline.reset();
            _router.host_reset();
            _fallback_used = false;
            // A reboot is a new boot, as without a card: the image chosen
            // again (an assignment kept since the last boot takes effect
            // here), a fresh epoch and frame. If nothing can be prepared
            // the host is not reset, and keeps running what it has.
            if (_booted && _sequencer.host_released() && _config.host_booter != nullptr &&
                !fill_boot_function(std::nullopt)) {
                return proto::CommandStatus::internal_error;
            }
            if (!bmc->restart()) {
                return proto::CommandStatus::internal_error;
            }
            if (_sequencer.host_released()) {
                watch_host_start();
            }
            return proto::CommandStatus::ok;
        case proto::HostPowerAction::off:
            return proto::CommandStatus::unsupported;  // no BMC (with one, card_power_off)
    }
    return proto::CommandStatus::malformed;
}

auto HelmDaemon::relay_host_power(const proto::HostPower& order, std::span<const std::byte> frame)
    -> proto::CommandStatus {
    constexpr auto command = proto::link_record_command(proto::RecordType::host_power);
    const auto answer = [&](proto::CommandStatus status) {
        _router.record_outcome(order.seq, command, status);
        return status;
    };
    switch (order.action) {
        case proto::HostPowerAction::on:
            // helm runs only while the host does (Requirement 9.1).
            return answer(proto::CommandStatus::use_redfish_driver);
        case proto::HostPowerAction::hold:
            // Hull and the helm group keep running with no tenant
            // (Requirement 9.4): the controller stops its guests first,
            // force or not, because helm cannot stop one without hull.
            if (_router.vm_count() > 0) {
                return answer(proto::CommandStatus::conflict);
            }
            _host_override = HostPowerOverride::hold;
            return answer(proto::CommandStatus::ok);
        case proto::HostPowerAction::cycle:
        case proto::HostPowerAction::off:
            break;
    }
    if (!_router.relay_host_power(frame, [this, order](helm::mailbox::Status status) {
            on_power_relayed(order, status);
        })) {
        return answer(proto::CommandStatus::conflict);  // another order is on its way
    }
    return proto::CommandStatus::ok;
}

auto HelmDaemon::on_power_relayed(const proto::HostPower& order, helm::mailbox::Status status)
    -> void {
    constexpr auto command = proto::link_record_command(proto::RecordType::host_power);
    const bool fallback =
        status == helm::mailbox::Status::timed_out && _config.relay_fallback != nullptr;
    if (status != helm::mailbox::Status::ok && !fallback) {
        _router.record_outcome(order.seq, command, static_cast<proto::CommandStatus>(status));
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.power_relay_refused;
        return;
    }
    // Either way the host goes and helm with it: report, then flush.
    _router.record_outcome(order.seq, command, proto::CommandStatus::ok);
    _start_deadline.reset();
    _router.host_reset();
    if (_config.before_host_off) {
        _config.before_host_off();
    }
    if (!fallback) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.power_relayed;
        return;
    }
    // Requirement 9.3: hull did not answer, so the BMC does it.
    auto* bmc = _config.relay_fallback;
    const auto done = order.action == proto::HostPowerAction::cycle ? bmc->restart()
                      : order.force                                 ? bmc->power_off()
                                                                    : bmc->shutdown();
    const std::scoped_lock lock{_inbox_mutex};
    ++(done ? _stats.power_fallbacks : _stats.power_fallback_failed);
}

auto HelmDaemon::card_power_off(bool force) -> void {
    _start_deadline.reset();
    _router.host_reset();
    if (_config.before_host_off) {
        _config.before_host_off();
    }
    // GracefulShutdown lets hull stop; ForceOff when the controller said
    // so. helm stops with the card either way.
    const auto done = force ? _config.card_power->power_off() : _config.card_power->shutdown();
    if (!done) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.card_power_off_failed;
    }
}

auto HelmDaemon::apply_decommission(const proto::Decommission& order,
                                    std::span<const std::byte> frame) -> proto::CommandStatus {
    constexpr auto command = proto::link_record_command(proto::RecordType::decommission);
    const auto answer = [&](proto::CommandStatus status) {
        _router.record_outcome(order.seq, command, status);
        return status;
    };
    if (_config.controller_keys == nullptr || frame.size() != proto::decommission_size ||
        !_config.controller_keys->verify(proto::host_lifecycle_signed_bytes(frame), order.signature,
                                         order.key_id)) {
        return answer(proto::CommandStatus::bad_signature);
    }
    if (const auto claimed = _router.claim_sequence(order.seq, command);
        claimed != proto::CommandStatus::ok) {
        return answer(claimed);
    }
    if (_decommission || _decommissioned) {
        return answer(proto::CommandStatus::ok);  // already under way
    }
    // Requirement 5.1: the controller moves everything off first.
    if (server_in_use()) {
        return answer(proto::CommandStatus::conflict);
    }
    _decommission = DecommissionRun{.phase = DecommissionPhase::keys,
                                    .frame = {frame.begin(), frame.end()},
                                    .slots = {},
                                    .media_deadline = std::nullopt,
                                    .next_media = {}};
    // Kept before the first step, so a power loss from here on resumes.
    if (_config.store != nullptr) {
        const auto bytes = encode_decommission_state(
            {.phase = DecommissionPhase::keys, .frame = _decommission->frame});
        if (!bytes || !_config.store->put(decommission_object, *bytes)) {
            _decommission.reset();
            return answer(proto::CommandStatus::internal_error);
        }
    }
    if (_config.enrollment != nullptr && !enrollment_event(EnrollmentEvent::decommission)) {
        _decommission.reset();
        if (_config.store != nullptr) {
            (void)_config.store->remove(decommission_object);
        }
        return answer(proto::CommandStatus::internal_error);
    }
    hold_host_for_decommission();
    return answer(proto::CommandStatus::ok);
}

auto HelmDaemon::server_in_use() const -> bool {
    if (_router.vm_count() > 0 || _router.network_volume_count() > 0 ||
        _keys->attachment_key_count() > 0) {
        return true;
    }
    const auto me = _router.server_id();
    for (const auto& [volume, config] : _volume_configs) {
        const auto c = proto::decode_replica_config(config.frame);
        if (c && std::ranges::any_of(c->members, [me](const proto::ReplicaMember& m) {
                return m.server_id == me;
            })) {
            return true;
        }
    }
    return std::ranges::any_of(_layouts, [](const auto& entry) { return entry.second.member; });
}

auto HelmDaemon::hold_host_for_decommission() -> void {
    _host_override = HostPowerOverride::hold;
    _start_deadline.reset();
    if (_sequencer.host_released()) {
        _sequencer.hold_host();
        _router.host_reset();
    }
}

auto HelmDaemon::load_decommission() -> bool {
    // helm's own state says a decommission was accepted: it resumes
    // whatever became of the record (without one, from the keys step;
    // the order is only re-checked when it is there to check).
    const bool accepted = _config.enrollment != nullptr &&
                          _config.enrollment->state() == EnrollmentState::decommissioning;
    const auto resume_unrecorded = [this] {
        _decommission = DecommissionRun{.phase = DecommissionPhase::keys,
                                        .frame = {},
                                        .slots = {},
                                        .media_deadline = std::nullopt,
                                        .next_media = {}};
        hold_host_for_decommission();
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.decommissions;
        return true;
    };
    if (_config.store == nullptr) {
        return accepted && resume_unrecorded();
    }
    const auto bytes = _config.store->get(decommission_object);
    if (!bytes || !*bytes) {
        return accepted && resume_unrecorded();
    }
    const auto state = decode_decommission_state(**bytes);
    const auto order = state ? proto::decode_decommission(state->frame)
                             : std::unexpected(proto::DecodeError::truncated);
    // Checked again: only the controller's order erases a server. A copy
    // from a rolled-back store is still resumed: its steps only repeat.
    if (!order || order->server_id != _router.server_id() || _config.controller_keys == nullptr ||
        !_config.controller_keys->verify(proto::host_lifecycle_signed_bytes(state->frame),
                                         order->signature, order->key_id)) {
        (void)_config.store->remove(decommission_object);
        return accepted && resume_unrecorded();
    }
    // A power loss between keeping the record and the enrollment state.
    if (_config.enrollment != nullptr && _config.enrollment->enrolled()) {
        (void)enrollment_event(EnrollmentEvent::decommission);
    }
    _decommission = DecommissionRun{.phase = state->phase,
                                    .frame = state->frame,
                                    .slots = {},
                                    .media_deadline = std::nullopt,
                                    .next_media = {}};
    hold_host_for_decommission();
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.decommissions;
    }
    return true;
}

auto HelmDaemon::save_decommission() -> void {
    if (_config.store == nullptr || !_decommission) {
        return;
    }
    const auto bytes =
        encode_decommission_state({.phase = _decommission->phase, .frame = _decommission->frame});
    if (!bytes || !_config.store->put(decommission_object, *bytes)) {
        // The work goes on; a power loss now repeats a step.
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.decommission_retries;
    }
}

auto HelmDaemon::step_decommission() -> void {
    auto& run = *_decommission;
    if (run.phase == DecommissionPhase::keys) {
        // Requirement 5.2: VM keys, then the master key. Every volume on
        // the server is crypto-erased from here on.
        if (!_keys->destroy_all()) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.decommission_retries;
            return;
        }
        report(proto::DecommissionProgress{.step = proto::DecommissionStep::keys_destroyed,
                                           .result = std::nullopt,
                                           .slot = 0,
                                           .drive_serial = {}});
        run.phase = DecommissionPhase::media;
        save_decommission();
    }
    if (run.phase == DecommissionPhase::media) {
        if (!_booted) {
            // A resumed decommission, or one sent before helm booted: the
            // storage roles must be up to sanitize. The host stays held.
            _boot_at = now();
            return;
        }
        if (now() < run.next_media) {
            return;
        }
        run.next_media = now() + _config.check_interval;
        if (!run.media_deadline) {
            run.media_deadline = now() + _config.sanitize_timeout;
        }
        const bool overdue = now() >= *run.media_deadline;
        bool all_done = true;
        for (auto& [n, slot] : _slots) {
            auto& step = run.slots[n];
            if (step != SanitizeStep::done && !sanitize_slot(*slot, step, overdue)) {
                all_done = false;
            }
        }
        if (!all_done) {
            return;
        }
        run.phase = DecommissionPhase::identity;
        save_decommission();
    }
    if (run.phase == DecommissionPhase::identity) {
        finish_decommission();
    }
}

auto HelmDaemon::sanitize_slot(SlotState& slot, SanitizeStep& step, bool overdue) -> bool {
    if (!slot.link || !slot.inventory) {
        // Not attached (a dead board, or still starting): waited for
        // until the deadline, then its drives are reported failed.
        if (!overdue) {
            return false;
        }
        report_failed_drives(slot.number);
        step = SanitizeStep::done;
        return true;
    }
    // Only the storage roles keep data at rest outside the volumes the
    // master key protected; network and blk boards have nothing to erase.
    if (!is_hold(slot) && !is_khold(slot)) {
        step = SanitizeStep::done;
        return true;
    }
    auto st = slot.link->sanitize(step == SanitizeStep::pending ? oar::SanitizeOp::start
                                                                : oar::SanitizeOp::query);
    if (!st) {
        if (st.error().code == LinkErrc::refused || overdue) {
            // A role that cannot sanitize: its drives must be destroyed.
            report_failed_drives(slot.number);
            step = SanitizeStep::done;
            return true;
        }
        return false;  // asked again on the next pass
    }
    if (st->state == oar::SanitizeState::running) {
        step = SanitizeStep::running;
        if (overdue) {
            report_failed_drives(slot.number);
            step = SanitizeStep::done;
            return true;
        }
        return false;
    }
    std::uint64_t sanitized = 0;
    std::uint64_t failed = 0;
    for (const auto& d : st->drives) {
        report(proto::DecommissionProgress{.step = proto::DecommissionStep::media,
                                           .result = d.result,
                                           .slot = slot.number,
                                           .drive_serial = d.serial});
        ++(d.result == proto::SanitizeResult::failed ? failed : sanitized);
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        _stats.drives_sanitized += sanitized;
        _stats.drives_failed += failed;
    }
    step = SanitizeStep::done;
    return true;
}

auto HelmDaemon::report_failed_drives(SlotNumber slot) -> void {
    std::vector<proto::IdentityText> serials;
    proto::IdentityText board{};
    if (_config.identity != nullptr) {
        // What the role said this boot, else what the baseline recorded.
        const auto collect = [&](const proto::HardwareIdentity& id) {
            for (const auto& d : id.drives) {
                if (d.slot == slot) {
                    serials.push_back(d.serial);
                }
            }
            for (const auto& s : id.slots) {
                if (s.slot == slot) {
                    board = s.serial;
                }
            }
        };
        collect(_config.identity->current());
        if (serials.empty() && _config.identity->baseline()) {
            collect(*_config.identity->baseline());
        }
    }
    if (serials.empty()) {
        // No drive known by serial: the board stands for them, so the
        // controller still learns this slot's media were not sanitized.
        serials.push_back(proto::detail::empty_text(board)
                              ? proto::identity_text("slot " + std::to_string(slot))
                              : board);
    }
    for (const auto& serial : serials) {
        report(proto::DecommissionProgress{.step = proto::DecommissionStep::media,
                                           .result = proto::SanitizeResult::failed,
                                           .slot = slot,
                                           .drive_serial = serial});
    }
    const std::scoped_lock lock{_inbox_mutex};
    _stats.drives_failed += serials.size();
}

auto HelmDaemon::finish_decommission() -> void {
    report(proto::DecommissionProgress{.step = proto::DecommissionStep::identity_cleared,
                                       .result = std::nullopt,
                                       .slot = 0,
                                       .drive_serial = {}});
    if (_config.identity != nullptr) {
        _config.identity->clear_baseline();
    }
    if (_config.enrollment != nullptr) {
        (void)enrollment_event(EnrollmentEvent::decommissioned);  // back to unenrolled
    }
    _decommission.reset();
    _decommissioned = true;
    _boot_at.reset();
    if (_booted) {
        shutdown();
        _booted = false;
    }
    if (_config.on_decommissioned) {
        _config.on_decommissioned();
    } else if (_config.store != nullptr) {
        (void)_config.store->remove(decommission_object);
    }
}

auto HelmDaemon::enrolled() const noexcept -> bool {
    return _config.enrollment == nullptr ||
           (_config.enrollment->enrolled() &&
            _config.enrollment->server_id() == _router.server_id());
}

auto HelmDaemon::enrollment_event(EnrollmentEvent event) -> bool {
    if (_config.enrollment->apply(event)) {
        return true;
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++_stats.decommission_retries;
    return false;
}

auto HelmDaemon::power_host_on() -> proto::CommandStatus {
    _host_override = HostPowerOverride::none;
    if (_boot_at) {
        // The power-on wait (cold-start Requirement 3.5): boot at the next
        // pass, through boot_if_due and on_boot as a timed boot would.
        _host_override = HostPowerOverride::on;
        return proto::CommandStatus::ok;
    }
    if (!_booted) {
        return boot().host_released ? proto::CommandStatus::ok
                                    : proto::CommandStatus::internal_error;
    }
    if (_sequencer.host_released()) {
        return proto::CommandStatus::ok;
    }
    _fallback_used = false;
    if (_config.host_booter != nullptr && !fill_boot_function(std::nullopt)) {
        return proto::CommandStatus::internal_error;
    }
    if (!_sequencer.release_host()) {
        return proto::CommandStatus::internal_error;
    }
    watch_host_start();
    return proto::CommandStatus::ok;
}

auto HelmDaemon::run(const std::stop_token& stop) -> void {
    // Wake the loop promptly when stop is requested.
    const std::stop_callback wake{stop, [this] {
                                      const std::scoped_lock lock{_inbox_mutex};
                                      _inbox_ready.notify_all();
                                  }};
    while (!stop.stop_requested()) {
        run_once(_config.tick);
    }
}

auto HelmDaemon::run_once(std::chrono::milliseconds wait) -> void {
    std::vector<Item> items;
    {
        std::unique_lock lock{_inbox_mutex};
        if (_inbox.empty() && wait.count() > 0 && !bulk_pending()) {
            _inbox_ready.wait_for(lock, wait);
        }
        items.swap(_inbox);
    }
    // Control first (keys, commands, credentials, leases: everything the
    // inbox carries goes out now, or queues behind a bulk transfer of its
    // own type), then status polls, then one chunk of each link's oldest
    // bulk transfer (fleet-scale-networking Requirement 6.4).
    for (auto& item : items) {
        handle(item);
    }
    if (_decommission) {
        step_decommission();  // before anything else (Requirement 5.5)
    }
    if (_config.on_loop) {
        _config.on_loop();
    }
    boot_if_due();
    if (_booted) {
        read_disk_boot();
    }
    if (!_helm_group.empty() && _router.stats().agent_restarts != _helm_group_restarts) {
        relay_helm_group();  // hull's new agent starts from hull.conf's group
    }
    _router.poll();
    check_host_start();
    check_boot_release();
    report_identity();
    if (now() >= _next_check) {
        check();
        _next_check = now() + _config.check_interval;
    }
    if (now() >= _next_reports) {
        take_hold_reports();
        _next_reports = now() + _config.report_interval;
    }
    if (now() >= _next_identity) {
        for (auto& [n, slot] : _slots) {
            poll_identity(*slot);
        }
        _next_identity = now() + _config.identity_interval;
    }
    pump_bulk();
    _groups.poll();
    _security_usage.poll();
    _nat_usage.poll();
    _stream_status.poll();
    _edges.poll();
    if (_card_status) {
        _card_status->poll();
    }
    if (_config.card_watchdog != nullptr && !_config.card_watchdog->pet(now())) {
        ++_stats.card_watchdog_failures;
    }
    publish();
}

auto HelmDaemon::bulk_pending() const -> bool {
    return std::ranges::any_of(
        _slots, [](const auto& kv) { return kv.second->link && kv.second->link->bulk_pending(); });
}

auto HelmDaemon::pump_bulk() -> void {
    std::uint64_t chunks = 0;
    for (auto& [n, slot] : _slots) {
        if (slot->link && slot->link->bulk_pending()) {
            static_cast<void>(slot->link->pump_bulk());
            ++chunks;
        }
    }
    if (chunks != 0) {
        const std::scoped_lock lock{_inbox_mutex};
        _stats.bulk_chunks += chunks;
    }
}

auto HelmDaemon::shutdown() -> void {
    _sequencer.shutdown();
    for (auto& [n, slot] : _slots) {
        detach(*slot);
        slot->pending = false;
    }
    publish();
}

auto HelmDaemon::attached(SlotNumber slot) const -> bool {
    const auto it = _slots.find(slot);
    return it != _slots.end() && it->second->link != nullptr;
}

auto HelmDaemon::stats() const -> DaemonStats {
    const std::scoped_lock lock{_inbox_mutex};
    return _stats;
}

auto HelmDaemon::role_health(SlotNumber slot) const -> std::optional<oar::Health> {
    const auto it = _slots.find(slot);
    return it == _slots.end() ? std::nullopt : it->second->health;
}

// ---- inbound, any thread ------------------------------------------------------

auto HelmDaemon::enqueue(Item item) -> void {
    const std::scoped_lock lock{_inbox_mutex};
    if (_inbox.size() >= _config.max_inbox) {
        ++_stats.inbox_dropped;
        return;
    }
    _inbox.push_back(std::move(item));
    _inbox_ready.notify_one();
}

auto HelmDaemon::on_envelope(const proto::Envelope& envelope) -> void {
    enqueue(envelope);
}

auto HelmDaemon::on_map_update(const proto::MapUpdate& update, std::span<const std::byte> frame)
    -> void {
    enqueue(MapFrame{.vni = update.vni,
                     .map_version = update.map_version,
                     .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_replica_config(const proto::ReplicaConfig& config,
                                   std::span<const std::byte> frame) -> void {
    enqueue(ConfigFrame{.volume_id = config.volume_id,
                        .epoch = config.epoch,
                        .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_volume_op(const proto::VolumeOp& /*op*/, std::span<const std::byte> frame)
    -> void {
    enqueue(OpFrame{.frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_lease_grant(const proto::LeaseGrant& grant) -> void {
    enqueue(grant);
}

auto HelmDaemon::on_role_certificate(const proto::RoleCertificate& certificate) -> void {
    enqueue(certificate);
}

auto HelmDaemon::on_volume_key(const proto::VolumeKey& /*key*/, std::span<const std::byte> frame)
    -> void {
    enqueue(KeyFrame{.frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_tunnel_peers(const proto::TunnelPeers& peers, std::span<const std::byte> frame)
    -> void {
    enqueue(PeersFrame{.peers = peers, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_image_key(const proto::ImageKey& /*key*/, std::span<const std::byte> frame)
    -> void {
    enqueue(ImageKeyFrame{.frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_vpc_config(const proto::VpcConfigFrame& config,
                               std::span<const std::byte> frame) -> void {
    enqueue(VpcFrame{.vni = config.vni,
                     .config_version = config.config_version,
                     .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_group_policy(const proto::GroupPolicy& policy, std::span<const std::byte> frame)
    -> void {
    enqueue(PolicyFrame{.policy = policy, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_group_members(const proto::GroupMembers& members,
                                  std::span<const std::byte> frame) -> void {
    enqueue(MembersFrame{.members = members, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_security_policy(const proto::SecurityPolicy& policy,
                                    std::span<const std::byte> frame) -> void {
    enqueue(SecurityFrame{.vni = policy.vni,
                          .policy_version = policy.policy_version,
                          .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_edge_mapping(const proto::EdgeMapping& mapping,
                                 std::span<const std::byte> frame) -> void {
    EdgeFrame item{.mapping = mapping, .frame = {frame.begin(), frame.end()}};
    item.mapping.entries.clear();
    enqueue(std::move(item));
}

auto HelmDaemon::on_power_policy(const proto::PowerPolicy& policy, std::span<const std::byte> frame)
    -> void {
    enqueue(PowerPolicyFrame{.policy = policy, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_boot_image(const proto::BootImage& assignment, std::span<const std::byte> frame)
    -> void {
    enqueue(BootImageFrame{.assignment = assignment, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_card_placement(const proto::CardPlacement& placement,
                                   std::span<const std::byte> frame) -> void {
    enqueue(CardPlacementFrame{.placement = placement, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_service_vm_layout(const proto::ServiceVmLayout& layout,
                                      std::span<const std::byte> frame) -> void {
    enqueue(ServiceLayoutFrame{.layout = layout, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_host_firmware_apply(const proto::HostFirmwareApply& order,
                                        std::span<const std::byte> frame) -> void {
    enqueue(FirmwareApplyFrame{.order = order, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_host_power(const proto::HostPower& order, std::span<const std::byte> frame)
    -> void {
    enqueue(HostPowerFrame{.order = order, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_helm_group(const proto::HelmGroup& group, std::span<const std::byte> frame)
    -> void {
    enqueue(HelmGroupFrame{.group = group, .frame = {frame.begin(), frame.end()}});
}

// helm verifies a helm_group itself, as hull does again: helm keeps it and
// sends it to hull after every agent restart, so an unsigned one must not
// take the kept one's place. Only a newer group_version replaces it.
auto HelmDaemon::apply_helm_group(const proto::HelmGroup& group, std::span<const std::byte> frame)
    -> bool {
    if (!_config.relay_helm_group || _config.controller_keys == nullptr ||
        frame.size() != proto::helm_group_size || group.server_id != _router.server_id() ||
        !_config.controller_keys->verify(proto::helm_group_signed_bytes(frame), group.signature,
                                         group.key_id) ||
        (!_helm_group.empty() && group.group_version <= _helm_group_version)) {
        return false;
    }
    _helm_group.assign(frame.begin(), frame.end());
    _helm_group_version = group.group_version;
    if (_config.store != nullptr) {
        // Best effort: without it the controller's next copy does.
        (void)_config.store->put(helm_group_object, frame);
    }
    relay_helm_group();
    return true;
}

auto HelmDaemon::relay_helm_group() -> void {
    if (_helm_group.empty()) {
        return;
    }
    _helm_group_restarts = _router.stats().agent_restarts;
    (void)_router.relay_helm_group(_helm_group, [this](helm::mailbox::Status status) {
        const std::scoped_lock lock{_inbox_mutex};
        ++(status == helm::mailbox::Status::ok ? _stats.helm_groups_applied
                                               : _stats.helm_groups_not_applied);
    });
}

// The group kept before a restart, checked again (a store rolled back or
// written by an older helm must not skip the signature).
auto HelmDaemon::load_helm_group() -> void {
    if (!_config.relay_helm_group || _config.store == nullptr) {
        return;
    }
    const auto bytes = _config.store->get(helm_group_object);
    if (!bytes || !*bytes) {
        return;
    }
    const auto group = proto::decode_helm_group(**bytes);
    if (!group || !apply_helm_group(*group, **bytes)) {
        (void)_config.store->remove(helm_group_object);
    }
}

auto HelmDaemon::on_decommission(const proto::Decommission& order, std::span<const std::byte> frame)
    -> void {
    enqueue(DecommissionFrame{.order = order, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_standing_set(const proto::StandingSet& /*set*/,
                                 std::span<const std::byte> frame) -> void {
    enqueue(StandingSetFrame{.frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_instance_metadata(const proto::InstanceMetadata& metadata,
                                      std::span<const std::byte> frame) -> void {
    enqueue(MetadataFrame{.nic_id = metadata.nic_id,
                          .metadata_version = metadata.metadata_version,
                          .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_volume_layout(const proto::VolumeLayout& layout,
                                  std::span<const std::byte> frame) -> void {
    // The session checked that the frame is addressed to this server.
    const auto roles = layout_roles(layout, layout.server_id);
    enqueue(LayoutFrame{.volume_id = layout.volume_id,
                        .epoch = layout.epoch,
                        .member = roles.member,
                        .attached = roles.attached,
                        .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_self_test(const proto::SelfTest& request) -> void {
    enqueue(request);
}

auto HelmDaemon::on_rotate_vtep_key(const proto::RotateVtepKey& request) -> void {
    enqueue(request);
}

auto HelmDaemon::on_frame_notice(const proto::FrameNotice& notice) -> void {
    enqueue(notice);
}

auto HelmDaemon::on_vpc_stream(const proto::VpcStream& stream, std::span<const std::byte> frame)
    -> void {
    enqueue(StreamFrame{.vni = stream.vni, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_edge_group(const proto::EdgeGroup& group, std::span<const std::byte> frame)
    -> void {
    enqueue(EdgeGroupFrame{.group_id = group.group_id,
                           .group_version = group.group_version,
                           .peer = (group.flags & proto::edge_group_flag_peer) != 0,
                           .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_vtep_credential(const proto::VtepCredential& credential,
                                    std::span<const std::byte> frame) -> void {
    enqueue(CredentialFrame{.credential = credential, .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_cell_key_certificate(const proto::CellKeyCertificate& certificate,
                                         std::span<const std::byte> frame) -> void {
    enqueue(CellKeyFrame{.revocations = false,
                         .cell_key_id = certificate.cell_key_id,
                         .order = certificate.serial,
                         .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_cell_key_revocations(const proto::CellKeyRevocations& list,
                                         std::span<const std::byte> frame) -> void {
    enqueue(CellKeyFrame{.revocations = true,
                         .cell_key_id = 0,
                         .order = list.list_version,
                         .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::on_credential_revocations(const proto::CredentialRevocations& list,
                                           std::span<const std::byte> frame) -> void {
    enqueue(RevocationsFrame{.cell_id = list.cell_id,
                             .list_version = list.list_version,
                             .frame = {frame.begin(), frame.end()}});
}

auto HelmDaemon::post_host_slot(const mailbox::Slot& slot) -> void {
    if (!card_serves()) {
        // No mailbox on a card that failed its checks (Requirement 1.1).
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.card_host_slots_dropped;
        return;
    }
    enqueue(slot);
}

auto HelmDaemon::inventory() const -> proto::Inventory {
    const std::scoped_lock lock{_snapshot_mutex};
    return _snapshot;
}

auto HelmDaemon::boot_cache() const -> std::optional<proto::BootCache> {
    const std::scoped_lock lock{_snapshot_mutex};
    return _boot_cache;
}

// ---- loop thread --------------------------------------------------------------

auto HelmDaemon::handle(Item& item) -> void {
    if ((_decommission || _decommissioned) && !std::holds_alternative<DecommissionFrame>(item)) {
        // Nothing but the decommission's own steps (design "helm
        // states"): no VM may start, and no frame or key is kept, on a
        // server whose keys are going or gone.
        if (const auto* order = std::get_if<HostPowerFrame>(&item)) {
            _router.record_outcome(order->order.seq,
                                   proto::link_record_command(proto::RecordType::host_power),
                                   proto::CommandStatus::conflict);
        } else if (const auto* apply = std::get_if<FirmwareApplyFrame>(&item)) {
            _router.record_outcome(
                apply->order.seq,
                proto::link_record_command(proto::RecordType::host_firmware_apply),
                proto::CommandStatus::conflict);
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.decommission_dropped;
        return;
    }
    if (!enrolled() && !_decommission) {
        // Requirement 1.1: an unenrolled helm accepts no envelope, frame
        // or key record.
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.unenrolled_dropped;
        return;
    }
    if (const auto* env = std::get_if<proto::Envelope>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.envelopes;
        }
        _router.on_envelope(*env);
    } else if (auto* map = std::get_if<MapFrame>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.map_updates;
        }
        keep_standing_frame(proto::RecordType::map_update, map->frame);
        apply_map(*map);
    } else if (const auto* slot = std::get_if<mailbox::Slot>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.host_slots;
        }
        _router.on_host_slot(*slot);
    } else if (auto* config = std::get_if<ConfigFrame>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.replica_configs;
        }
        forward_config(*config);
    } else if (const auto* op = std::get_if<OpFrame>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.volume_ops;
        }
        forward_op(*op);
    } else if (const auto* grant = std::get_if<proto::LeaseGrant>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.lease_grants;
        }
        forward_grant(*grant);
    } else if (const auto* key = std::get_if<KeyFrame>(&item)) {
        // Opened in the secure element and kept wrapped, per attachment,
        // for the attach that delivers it (KeyStore).
        const auto kept = _keys->put_attachment_key(key->frame);
        const std::scoped_lock lock{_inbox_mutex};
        ++(kept ? _stats.volume_keys : _stats.volume_keys_refused);
    } else if (const auto* image = std::get_if<ImageKeyFrame>(&item)) {
        // Opened in the secure element and kept wrapped until the
        // CREATE_VOLUME of the image volume it names (KeyStore).
        const auto kept = _keys->put_image_key(image->frame);
        const std::scoped_lock lock{_inbox_mutex};
        ++(kept ? _stats.image_keys : _stats.image_keys_refused);
    } else if (const auto* cert = std::get_if<proto::RoleCertificate>(&item)) {
        deliver_certificate(*cert);
    } else if (const auto* peers = std::get_if<PeersFrame>(&item)) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.tunnel_peer_sets;
        }
        keep_standing_frame(proto::RecordType::tunnel_peers, peers->frame);
        forward_peers(*peers);
    } else if (const auto* policy = std::get_if<PolicyFrame>(&item)) {
        _groups.on_group_policy(policy->policy, policy->frame);
    } else if (auto* metadata = std::get_if<MetadataFrame>(&item)) {
        keep_standing_frame(proto::RecordType::instance_metadata, metadata->frame);
        keep_metadata(*metadata);
    } else if (const auto* members = std::get_if<MembersFrame>(&item)) {
        _groups.on_group_members(members->members, members->frame);
    } else if (auto* vpc = std::get_if<VpcFrame>(&item)) {
        keep_standing_frame(proto::RecordType::vpc_config, vpc->frame);
        forward_vpc_config(*vpc);
    } else if (auto* security = std::get_if<SecurityFrame>(&item)) {
        keep_standing_frame(proto::RecordType::security_policy, security->frame);
        forward_security_policy(*security);
    } else if (const auto* edge = std::get_if<EdgeFrame>(&item)) {
        _edges.on_edge_mapping(edge->mapping, edge->frame);
    } else if (auto* layout = std::get_if<LayoutFrame>(&item)) {
        forward_layout(*layout);
    } else if (const auto* test = std::get_if<proto::SelfTest>(&item)) {
        forward_self_test(*test);
    } else if (const auto* power = std::get_if<PowerPolicyFrame>(&item)) {
        // Verified and kept for the next time helm's power returns
        // (cold-start Requirement 3.1); it does not move a boot already
        // scheduled.
        const bool kept =
            _config.power_policy != nullptr &&
            _config.power_policy->offer(power->policy, power->frame) == PolicyVerdict::kept;
        // Its time floor counts only once the record verified (Requirement 7.1).
        if (kept && _config.time_floor != nullptr) {
            (void)_config.time_floor->observe(power->policy.time_floor);
        }
        if (kept && _config.on_power_policy) {
            _config.on_power_policy(power->policy);
        }
        // keep_image promotes an image helm holds to LKG (Requirement
        // 2.3); the controller sends it only after the server booted that
        // image and passed its checks. Re-sending the LKG's digest is a
        // no-op, so every later policy may carry it.
        std::optional<bool> promoted;
        // The card's running slot first (Requirement 4.7): its digest is
        // never a hull image's.
        std::optional<bool> card_kept;
        if (kept && _config.card_updater != nullptr &&
            !proto::detail::all_zero(power->policy.keep_image)) {
            card_kept = _config.card_updater->keep(power->policy.keep_image, now());
            if (card_kept && _config.on_card_kept) {
                _config.on_card_kept(*card_kept);
            }
        }
        // A kvm host's running helm disk slot next: its digests are a
        // hull UKI's and a helm guest image's.
        std::optional<bool> disk_kept;
        if (kept && !card_kept && _config.helm_disk != nullptr &&
            !proto::detail::all_zero(power->policy.keep_image)) {
#if AK_CARDLESS_HOSTS
            disk_kept = _config.helm_disk->keep(power->policy.keep_image, now());
#endif
        }
        if (kept && !card_kept && !disk_kept && _config.images != nullptr &&
            !proto::detail::all_zero(power->policy.keep_image)) {
            auto p = _config.images->promote(power->policy.keep_image);
            promoted = p.has_value();
            if (p && !*p) {
                promoted.reset();
            }
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++(kept ? _stats.power_policies : _stats.power_policies_refused);
        if (promoted) {
            ++(*promoted ? _stats.images_promoted : _stats.image_promotions_failed);
        }
        if (card_kept) {
            ++(*card_kept ? _stats.card_promotions : _stats.card_promotions_refused);
        }
        if (disk_kept) {
            ++(*disk_kept ? _stats.helm_disk_promotions : _stats.helm_disk_promotions_refused);
        }
    } else if (const auto* card = std::get_if<BootImageFrame>(&item);
               card != nullptr && card->assignment.image.kind == proto::HostImageKind::card) {
        // The card's own image: written to the inactive slot, booted at
        // the next host power cycle; nothing restarts now (Requirement
        // 4.6). The host's assignment is untouched.
        const auto verdict = _config.card_images != nullptr && _config.card_updater != nullptr
                                 ? _config.card_images->offer(card->assignment, card->frame)
                                 : PolicyVerdict::none;
        bool ok = verdict == PolicyVerdict::kept;
        if (ok) {
            const auto r = _config.card_updater->apply(
                proto::boot_image_descriptor(card->frame),
                objstore::ObjectStore::Clock::now() + _config.card_fetch_timeout);
            ok = r == CardUpdateResult::written || r == CardUpdateResult::rearmed ||
                 r == CardUpdateResult::current;
            if (_config.on_card_image) {
                _config.on_card_image(r);
            }
        } else if (_config.on_card_image) {
            _config.on_card_image(std::unexpected(verdict));
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++(ok ? _stats.card_images : _stats.card_images_refused);
    } else if (const auto* guest = std::get_if<BootImageFrame>(&item);
               guest != nullptr &&
               guest->assignment.image.kind == proto::HostImageKind::helm_guest) {
        // A kvm host's helm guest image (task 5b): kept beside the hull
        // assignment, and the pair goes to the helm disk's inactive slot.
        // Nothing restarts now: the slot runs at the next power cycle.
        const bool kept = _config.helm_disk != nullptr && _config.helm_guest_images != nullptr &&
                          _config.helm_guest_images->offer(guest->assignment, guest->frame) ==
                              PolicyVerdict::kept;
        if (kept) {
            apply_helm_disk();
        } else {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.helm_disk_images_refused;
        }
    } else if (const auto* sv = std::get_if<BootImageFrame>(&item);
               sv != nullptr && sv->assignment.image.kind == proto::HostImageKind::storage_vm) {
        // The storage VM image (storage-vm-nvme task 6): kept, and the
        // set (hull, helm guest, storage VM) goes to the inactive slot
        // like a helm guest image's change. hull boots storage VMs from it
        // at the next power cycle.
        const bool kept =
            _config.helm_disk != nullptr && _config.storage_vm_images != nullptr &&
            _config.storage_vm_images->offer(sv->assignment, sv->frame) == PolicyVerdict::kept;
        if (kept) {
            apply_helm_disk();
        } else {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.helm_disk_images_refused;
        }
    } else if (const auto* svc = std::get_if<BootImageFrame>(&item);
               svc != nullptr && svc->assignment.image.kind == proto::HostImageKind::service_vm) {
        // A service VM image (hull-host-agent task 12e-2): kept by its
        // service's keeper and written with the set like a storage VM
        // image. The descriptor names the service, so the controller
        // cannot put one service's image in the other's place.
        const auto service = svc->assignment.image.service;
        BootImageKeeper* keeper = nullptr;
        for (std::size_t i = 0; i < slot_services.size(); ++i) {
            if (slot_services.at(i) == service) {
                keeper = _config.service_vm_images.at(i);
            }
        }
        const bool kept = _config.helm_disk != nullptr && keeper != nullptr &&
                          keeper->offer(svc->assignment, svc->frame) == PolicyVerdict::kept;
        if (kept) {
            apply_helm_disk();
        } else {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.helm_disk_images_refused;
        }
    } else if (const auto* assigned = std::get_if<BootImageFrame>(&item)) {
        // Kept for the next host boot; a running host is not rebooted for
        // it (the controller sends host_power cycle when it wants that).
        // A host held for want of any image boots now.
        const bool kept = _config.boot_images != nullptr &&
                          _config.boot_images->offer(assigned->assignment, assigned->frame) ==
                              PolicyVerdict::kept;
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++(kept ? _stats.boot_images : _stats.boot_images_refused);
        }
        if (kept && _config.helm_disk != nullptr) {
            apply_helm_disk();
        }
        if (kept && _booted && !_sequencer.host_released() && _config.host_booter != nullptr &&
            _host_override != HostPowerOverride::hold && fill_boot_function(std::nullopt) &&
            _sequencer.release_host()) {
            watch_host_start();
        }
    } else if (const auto* placement = std::get_if<CardPlacementFrame>(&item)) {
        // Kept for the next card boot: nothing moves under a running host
        // (design "Migration between placements").
        auto* keeper = _config.card_placement;
        const auto failures = keeper != nullptr ? keeper->variable_failures() : 0;
        const auto verdict = keeper != nullptr
                                 ? keeper->offer(placement->placement, placement->frame)
                                 : PolicyVerdict::bad_signature;
        if (_config.on_card_placement) {
            _config.on_card_placement(verdict,
                                      keeper != nullptr ? keeper->next_boot() : std::nullopt,
                                      keeper != nullptr && keeper->variable_failures() == failures);
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++(verdict == PolicyVerdict::kept ? _stats.card_placements
                                          : _stats.card_placements_refused);
    } else if (const auto* service_layout = std::get_if<ServiceLayoutFrame>(&item)) {
        // Kept for the next host boot's frame: a running hull keeps the
        // layout it measured (Requirement 11: drain, sanitize, record,
        // then a reboot the controller orders).
        const bool kept = _config.service_layouts != nullptr &&
                          _config.service_layouts->offer(
                              service_layout->layout, service_layout->frame) == PolicyVerdict::kept;
        const std::scoped_lock lock{_inbox_mutex};
        ++(kept ? _stats.service_layouts : _stats.service_layouts_refused);
    } else if (const auto* apply = std::get_if<FirmwareApplyFrame>(&item)) {
        const auto status = apply_host_firmware(apply->order, apply->frame);
        const std::scoped_lock lock{_inbox_mutex};
        ++(status == proto::CommandStatus::ok ? _stats.firmware_applies
                                              : _stats.firmware_applies_refused);
    } else if (const auto* helm_group = std::get_if<HelmGroupFrame>(&item)) {
        const bool kept = apply_helm_group(helm_group->group, helm_group->frame);
        const std::scoped_lock lock{_inbox_mutex};
        ++(kept ? _stats.helm_groups : _stats.helm_groups_refused);
    } else if (const auto* order = std::get_if<HostPowerFrame>(&item)) {
        const auto status = apply_host_power(order->order, order->frame);
        const std::scoped_lock lock{_inbox_mutex};
        ++(status == proto::CommandStatus::ok ? _stats.host_power : _stats.host_power_refused);
    } else if (const auto* retire = std::get_if<DecommissionFrame>(&item)) {
        const auto status = apply_decommission(retire->order, retire->frame);
        const std::scoped_lock lock{_inbox_mutex};
        ++(status == proto::CommandStatus::ok ? _stats.decommissions
                                              : _stats.decommissions_refused);
    } else if (const auto* standing = std::get_if<StandingSetFrame>(&item)) {
        // Verified, kept and anchored for the next time helm's power
        // returns (cold-start Requirement 4.2); it starts nothing now.
        const auto verdict = _config.standing_set != nullptr
                                 ? _config.standing_set->offer(standing->frame)
                                 : StandingVerdict::store_failed;
        const bool kept =
            verdict == StandingVerdict::kept || verdict == StandingVerdict::anchor_failed;
        if (kept && _config.time_floor != nullptr) {
            (void)_config.time_floor->observe(_config.standing_set->current()->time_floor);
        }
        // The frames kept follow the new set's NICs.
        if (kept && _config.standing_frames != nullptr) {
            _config.standing_frames->retain(&*_config.standing_set->current());
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++(kept ? _stats.standing_sets : _stats.standing_sets_refused);
    } else if (const auto* rotation = std::get_if<proto::RotateVtepKey>(&item)) {
        rotate_tunnel_key(*rotation);
    } else if (auto* credential = std::get_if<CredentialFrame>(&item)) {
        keep_credential(*credential);
    } else if (auto* list = std::get_if<RevocationsFrame>(&item)) {
        keep_revocations(*list);
    } else if (auto* cell_key = std::get_if<CellKeyFrame>(&item)) {
        keep_cell_key(*cell_key);
    } else if (const auto* notice = std::get_if<proto::FrameNotice>(&item)) {
        forward_notice(*notice);
    } else if (auto* stream = std::get_if<StreamFrame>(&item)) {
        forward_stream(*stream);
    } else if (auto* group = std::get_if<EdgeGroupFrame>(&item)) {
        keep_edge_group(*group);
    }
}

// ---- standing instances ---------------------------------------------------------

auto HelmDaemon::keep_standing_frame(proto::RecordType type, std::span<const std::byte> frame)
    -> void {
    if (_config.standing_frames == nullptr) {
        return;
    }
    const auto verdict = _config.standing_frames->offer(type, frame);
    if (verdict != FrameVerdict::kept && verdict != FrameVerdict::bad_signature &&
        verdict != FrameVerdict::store_failed) {
        return;  // not for a standing NIC, or no newer than the one kept
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++(verdict == FrameVerdict::kept ? _stats.standing_frames : _stats.standing_frames_refused);
}

auto HelmDaemon::seed_standing(const proto::StandingSet& set) -> void {
    // Handled here, on the loop thread, before the router can prepare a
    // standing start: the roles are up (boot), so each frame reaches them
    // now, ahead of the NIC plugs and attaches that need it.
    std::uint64_t seeded = 0;
    auto run = [&](Item item) {
        handle(item);
        ++seeded;
    };
    if (_config.standing_frames != nullptr) {
        for (auto& f : _config.standing_frames->frames()) {
            switch (f.type) {
                case proto::RecordType::tunnel_peers:
                    if (auto p = proto::decode_tunnel_peers(f.frame); p) {
                        run(PeersFrame{.peers = std::move(*p), .frame = std::move(f.frame)});
                    }
                    break;
                case proto::RecordType::vpc_config:
                    if (auto c = proto::decode_vpc_config(f.frame); c) {
                        run(VpcFrame{.vni = c->vni,
                                     .config_version = c->config_version,
                                     .frame = std::move(f.frame)});
                    }
                    break;
                case proto::RecordType::security_policy:
                    if (auto p = proto::decode_security_policy(f.frame); p) {
                        run(SecurityFrame{.vni = p->vni,
                                          .policy_version = p->policy_version,
                                          .frame = std::move(f.frame)});
                    }
                    break;
                case proto::RecordType::map_update:
                    if (auto m = proto::decode_map_update(f.frame); m) {
                        run(MapFrame{.vni = m->vni,
                                     .map_version = m->map_version,
                                     .frame = std::move(f.frame)});
                    }
                    break;
                case proto::RecordType::instance_metadata:
                    if (auto m = proto::decode_instance_metadata(f.frame); m) {
                        run(MetadataFrame{.nic_id = m->nic_id,
                                          .metadata_version = m->metadata_version,
                                          .frame = std::move(f.frame)});
                    }
                    break;
                default:
                    break;
            }
        }
    }
    // Requirement 5.1: each volume's frame to its storage role and its key
    // into the secure element, as for a live attach. decode_standing_set
    // decoded both strictly, so neither fails here.
    for (const auto& in : set.instances) {
        for (const auto& v : in.volumes) {
            if (v.frame_type == proto::StandingVolumeFrame::replica_config) {
                if (auto c = proto::decode_replica_config(v.frame); c) {
                    run(ConfigFrame{
                        .volume_id = c->volume_id, .epoch = c->epoch, .frame = v.frame});
                }
            } else if (auto l = proto::decode_volume_layout(v.frame); l) {
                const auto roles = layout_roles(*l, l->server_id);
                run(LayoutFrame{.volume_id = l->volume_id,
                                .epoch = l->epoch,
                                .member = roles.member,
                                .attached = roles.attached,
                                .frame = v.frame});
            }
            if (auto key = proto::encode_volume_key(v.key); key) {
                run(KeyFrame{.frame = std::move(*key)});
            }
        }
    }
    const std::scoped_lock lock{_inbox_mutex};
    _stats.standing_seeded += seeded;
}

// ---- VPC configuration ----------------------------------------------------------

auto HelmDaemon::is_net_role(const SlotState& slot) -> bool {
    return slot.link && slot.inventory && slot.inventory->role == oar::Role::net;
}

auto HelmDaemon::is_edge_role(const SlotState& slot) -> bool {
    return slot.link && slot.inventory && slot.inventory->role == oar::Role::edge;
}

auto HelmDaemon::count_vpc_refusal(const std::expected<void, LinkError>& r) -> void {
    if (!r) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.vpc_configs_refused;
    }
}

auto HelmDaemon::forward_vpc_config(VpcFrame& config) -> void {
    const auto kept = _vpc_configs.find(config.vni);
    if (kept != _vpc_configs.end() && config.config_version <= kept->second.config_version) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.vpc_configs_stale;
        return;
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.vpc_configs;
    }
    auto& frame = _vpc_configs.insert_or_assign(config.vni, std::move(config)).first->second;
    for (auto& [n, slot] : _slots) {
        if (is_net_role(*slot)) {
            slot->link->send_frame(mctp::VendorType::vpc_config, frame.frame,
                                   [this](const auto& r) { count_vpc_refusal(r); });
        }
    }
}

auto HelmDaemon::replay_vpc_configs(SlotState& slot) -> void {
    if (!is_net_role(slot)) {
        return;
    }
    // Replays on a new sideband go whole, before anything else: a
    // restarted role holds its configuration before its first prepare.
    for (const auto& [vni, config] : _vpc_configs) {
        count_vpc_refusal(slot.link->vpc_config(config.frame));
    }
}

// ---- security policies ------------------------------------------------------------

auto HelmDaemon::count_security_refusal(const std::expected<void, LinkError>& r) -> void {
    if (!r) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.security_policies_refused;
    }
}

auto HelmDaemon::forward_security_policy(SecurityFrame& policy) -> void {
    const auto kept = _security_policies.find(policy.vni);
    if (kept != _security_policies.end() && policy.policy_version <= kept->second.policy_version) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.security_policies_stale;
        return;
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.security_policies;
    }
    auto& frame = _security_policies.insert_or_assign(policy.vni, std::move(policy)).first->second;
    for (auto& [n, slot] : _slots) {
        if (is_net_role(*slot)) {
            count_security_refusal(slot->link->security_policy(frame.frame));
        }
    }
}

auto HelmDaemon::replay_security_policies(SlotState& slot) -> void {
    if (!is_net_role(slot)) {
        return;
    }
    for (const auto& [vni, policy] : _security_policies) {
        count_security_refusal(slot.link->security_policy(policy.frame));
    }
}

// ---- instance metadata ------------------------------------------------------------

auto HelmDaemon::count_metadata_refusal(const std::expected<void, LinkError>& r) -> void {
    if (!r) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.instance_metadata_refused;
    }
}

auto HelmDaemon::keep_metadata(MetadataFrame& metadata) -> void {
    const auto kept = _metadata.find(metadata.nic_id);
    if (kept != _metadata.end() && metadata.metadata_version <= kept->second.metadata_version) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.instance_metadata_stale;
        return;
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.instance_metadata;
    }
    const auto nic = metadata.nic_id;
    const auto& frame = _metadata.insert_or_assign(nic, std::move(metadata)).first->second;
    const auto home = _metadata_homes.find(nic);
    if (home == _metadata_homes.end()) {
        return;  // sent with the prepare that plugs the NIC
    }
    auto* slot = slot_state(home->second.slot);
    if (slot != nullptr && is_net_role(*slot)) {
        slot->link->send_frame(mctp::VendorType::instance_metadata, frame.frame,
                               [this](const auto& r) { count_metadata_refusal(r); });
    }
}

auto HelmDaemon::plug_metadata(SlotState& slot, oar::FunctionNumber fn, std::uint64_t nic_id)
    -> void {
    if (!is_net_role(slot)) {
        return;
    }
    _metadata_homes.insert_or_assign(nic_id, MetadataHome{.slot = slot.number, .fn = fn});
    if (const auto kept = _metadata.find(nic_id); kept != _metadata.end()) {
        slot.link->send_frame(mctp::VendorType::instance_metadata, kept->second.frame,
                              [this](const auto& r) { count_metadata_refusal(r); });
    }
    send_secrets(slot, nic_id);
}

auto HelmDaemon::set_storage_ports(VmId vm, std::uint8_t ports) -> void {
    ports = static_cast<std::uint8_t>(ports & oar::storage_port_mask);
    if (ports == 0) {
        _storage_ports.erase(vm);
    } else {
        _storage_ports.insert_or_assign(vm, ports);
    }
    update_storage_access(vm);
}

auto HelmDaemon::storage_ports(VmId vm) const -> std::uint8_t {
    const auto p = _storage_ports.find(vm);
    return p == _storage_ports.end() ? 0 : p->second;
}

auto HelmDaemon::storage_nic_prepared(SlotState& slot, const oar::PrepareFunction& request)
    -> void {
    if (!std::holds_alternative<oar::NicConfig>(request.config) || !is_net_role(slot)) {
        return;
    }
    // A prepare leaves the NIC's storage target closed on the role.
    _storage_nics.insert_or_assign(std::pair{slot.number, request.fn},
                                   StorageNic{.vm = request.vm_id});
    update_storage_access(request.vm_id);
}

auto HelmDaemon::storage_nic_cleaned(SlotNumber slot, oar::FunctionNumber fn) -> void {
    _storage_nics.erase(std::pair{slot, fn});  // its access went with it
}

auto HelmDaemon::set_storage_logins(VmId vm, std::vector<GuestLogin> logins) -> void {
    if (logins.empty()) {
        _storage_logins.erase(vm);
    } else {
        _storage_logins.insert_or_assign(vm, std::move(logins));
    }
    update_storage_access(vm);
}

auto HelmDaemon::update_storage_access(VmId vm) -> void {
    const auto ports = storage_ports(vm);
    for (auto& [key, nic] : _storage_nics) {
        if (nic.vm != vm) {
            continue;
        }
        const auto slot = _slots.find(key.first);
        const bool linked = slot != _slots.end() && slot->second->link;
        if (nic.sent != ports) {
            const bool sent =
                linked &&
                slot->second->link->storage_access({.fn = key.second, .ports = ports}).has_value();
            if (sent) {
                nic.sent = ports;
            }
            const std::scoped_lock lock{_inbox_mutex};
            ++(sent ? _stats.storage_access : _stats.storage_access_refused);
        }
        if (linked) {
            update_storage_logins(*slot->second, key.second, nic);
        }
    }
}

auto HelmDaemon::update_storage_logins(SlotState& slot, oar::FunctionNumber fn, StorageNic& nic)
    -> void {
    static const std::vector<GuestLogin> none;
    const auto found = _storage_logins.find(nic.vm);
    const auto& want = found == _storage_logins.end() ? none : found->second;
    const auto count = [this](bool sent) {
        const std::scoped_lock lock{_inbox_mutex};
        ++(sent ? _stats.storage_logins : _stats.storage_logins_refused);
    };
    // Gone first, so a NIC at its role's limit has room for the new ones.
    for (auto it = nic.logins.begin(); it != nic.logins.end();) {
        if (std::ranges::any_of(want, [&](const GuestLogin& l) { return l.volume == it->first; })) {
            ++it;
            continue;
        }
        const bool sent =
            slot.link->storage_login({.fn = fn, .volume_id = it->first, .access = std::nullopt})
                .has_value();
        count(sent);
        it = sent ? nic.logins.erase(it) : std::next(it);
    }
    for (const auto& l : want) {
        const auto held = nic.logins.find(l.volume);
        if (l.credentials == nullptr ||
            (held != nic.logins.end() && held->second == l.credentials)) {
            continue;
        }
        const bool sent =
            slot.link
                ->storage_login(
                    {.fn = fn, .volume_id = l.volume, .access = l.credentials->access(l.target_fn)})
                .has_value();
        count(sent);
        if (sent) {
            nic.logins.insert_or_assign(l.volume, l.credentials);
        }
    }
}

auto HelmDaemon::send_image_stores(SlotState& slot) -> void {
    if (!is_blk(slot) || _config.image_stores == nullptr || _config.image_stores->stores.empty()) {
        return;
    }
    // A role that predates the table refuses it (unsupported): counted,
    // and it keeps the stores it was started with.
    const bool sent = slot.link->image_stores(*_config.image_stores).has_value();
    const std::scoped_lock lock{_inbox_mutex};
    ++(sent ? _stats.image_stores : _stats.image_stores_refused);
}

auto HelmDaemon::replay_storage_access(SlotState& slot) -> void {
    std::set<VmId> vms;
    for (auto& [key, nic] : _storage_nics) {
        if (key.first == slot.number) {
            nic.sent = 0;        // a restarted role starts with the target closed
            nic.logins.clear();  // and with no logins
            vms.insert(nic.vm);
        }
    }
    for (const auto vm : vms) {
        update_storage_access(vm);
    }
}

auto HelmDaemon::send_secrets(SlotState& slot, std::uint64_t nic_id) -> void {
    if (_config.standing_set == nullptr || !_config.standing_set->current()) {
        return;
    }
    const auto& set = *_config.standing_set->current();
    const auto in = std::ranges::find_if(set.instances, [nic_id](const auto& i) {
        return std::ranges::any_of(i.nics, [nic_id](const auto& n) { return n.nic_id == nic_id; });
    });
    if (in == set.instances.end() || in->secrets.empty()) {
        return;
    }
    oar::InstanceSecrets out{.nic_id = nic_id, .vm_id = in->vm_id, .secrets = {}};
    out.secrets.reserve(in->secrets.size());
    bool sent = true;
    for (const auto& s : in->secrets) {
        oar::InstanceSecretValue v{.name = s.name, .value = {}};
        v.value.resize(s.ciphertext.size() - proto::aead_tag_size);
        if (!_keys->open_instance_secret(set.server_id, in->vm_id, s, v.value)) {
            sent = false;  // the value is zero on failure
            break;
        }
        out.secrets.push_back(std::move(v));
    }
    sent = sent && slot.link->instance_secrets(out).has_value();
    oar::wipe(out);
    const std::scoped_lock lock{_inbox_mutex};
    ++(sent ? _stats.instance_secrets : _stats.instance_secrets_refused);
}

auto HelmDaemon::unplug_metadata(SlotNumber slot, oar::FunctionNumber fn) -> void {
    const auto home = std::ranges::find_if(_metadata_homes, [&](const auto& kv) {
        return kv.second.slot == slot && kv.second.fn == fn;
    });
    if (home == _metadata_homes.end()) {
        return;
    }
    if (_metadata.erase(home->first) != 0) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.instance_metadata_dropped;
    }
    _metadata_homes.erase(home);
}

auto HelmDaemon::replay_metadata(SlotState& slot) -> void {
    if (!is_net_role(slot)) {
        return;
    }
    for (const auto& [nic, home] : _metadata_homes) {
        if (home.slot != slot.number) {
            continue;
        }
        if (const auto kept = _metadata.find(nic); kept != _metadata.end()) {
            count_metadata_refusal(slot.link->instance_metadata(kept->second.frame));
        }
        send_secrets(slot, nic);  // a restarted role lost them
    }
}

// ---- tunnel keys and network health -------------------------------------------

auto HelmDaemon::is_net(const SlotState& slot) -> bool {
    // Edge roles terminate the tunnel too: they are keyed, peered and
    // credentialed like network roles.
    return slot.link && slot.inventory &&
           (slot.inventory->role == oar::Role::net || slot.inventory->role == oar::Role::edge) &&
           nonzero(slot.inventory->vtep);
}

auto HelmDaemon::provision_tunnel(SlotState& slot) -> void {
    slot.keys_pending = false;
    if (!is_net(slot)) {
        return;
    }
    const auto& vtep = slot.inventory->vtep;
    std::expected<void, LinkError> done = std::unexpected(LinkError{.code = LinkErrc::bad_request});
    if (_keyring.ensure(vtep, slot.number)) {  // fails only if no key pair can be made
        done = _keyring.provision(*slot.link, vtep);
    }
    if (!done && done.error().code == LinkErrc::refused &&
        done.error().status == oar::Status::unsupported) {
        // A role run without a tunnel (ak-oar-net --tunnel-overhead 0): it
        // has no use for a key, and the inventory must not offer one.
        static_cast<void>(_keyring.forget(vtep));
        return;
    }
    slot.keys_pending = !done;
    if (done) {
        send_credentials(slot);
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++(done ? _stats.tunnel_provisioned : _stats.tunnel_provision_failed);
}

auto HelmDaemon::now_unix() const -> std::uint64_t {
    const auto t = _config.wall_clock ? _config.wall_clock() : std::chrono::system_clock::now();
    const auto secs =
        std::chrono::duration_cast<std::chrono::seconds>(t.time_since_epoch()).count();
    return secs < 0 ? 0 : static_cast<std::uint64_t>(secs);
}

auto HelmDaemon::poll_credential(SlotState& slot) -> void {
    if (!is_net(slot) || slot.keys_pending) {
        return;
    }
    const auto& vtep = slot.inventory->vtep;
    const auto key = _keyring.public_key(vtep);
    if (!key) {
        return;  // a role without a tunnel
    }
    if (const auto it = _credentials.find(vtep); it != _credentials.end()) {
        const auto& c = it->second.credential;
        // Renew with a third of the life left (Requirement 2.2).
        const auto renew_at = c.not_after - ((c.not_after - c.not_before) / 3);
        if (c.public_key == *key && now_unix() < renew_at) {
            return;
        }
    }
    if (slot.credential_asked == *key &&
        now() < slot.credential_asked_at + _config.identity_retry) {
        return;  // already with the controller
    }
    proto::CredentialRequest request{.slot = slot.number,
                                     .key_epoch = _keyring.key_epoch(slot.number),
                                     .vtep = {},
                                     .public_key = *key};
    std::ranges::copy(vtep, request.vtep.begin());
    slot.credential_asked = *key;
    slot.credential_asked_at = now();
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.credential_requests;
    }
    report(request);
}

auto HelmDaemon::keep_credential(CredentialFrame& credential) -> void {
    const auto& c = credential.credential;
    oar::Vtep vtep{};
    std::ranges::copy(c.vtep, vtep.begin());
    auto it = _credentials.find(vtep);
    if (it != _credentials.end()) {
        const auto& held = it->second.credential;
        // A credential for another key replaces the held one (a rotation);
        // for the same key only a newer one does.
        const bool newer = held.public_key != c.public_key || c.not_after > held.not_after ||
                           (c.not_after == held.not_after && c.serial > held.serial);
        if (!newer) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.vtep_credentials_stale;
            return;
        }
        it->second = std::move(credential);
    } else {
        it = _credentials.emplace(vtep, std::move(credential)).first;
    }
    bool refused = false;
    for (auto& [n, slot] : _slots) {
        if (!is_net(*slot) || slot->keys_pending || slot->inventory->vtep != vtep ||
            _keyring.public_key(vtep) != it->second.credential.public_key) {
            continue;  // held: the role gets it when keyed, if it still fits
        }
        // Answered: the renewal at two thirds of this credential's life is
        // a new request, not a retry of this one.
        slot->credential_asked = {};
        if (slot->link->vtep_credential(it->second.frame)) {
            slot->credential_held = it->second.credential.public_key;
        } else {
            slot->credential_held.reset();
            refused = true;
        }
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++_stats.vtep_credentials;
    if (refused) {
        ++_stats.vtep_credentials_refused;
    }
}

auto HelmDaemon::keep_revocations(RevocationsFrame& list) -> void {
    auto& held = _revocations[list.cell_id];
    if (list.list_version <= held.list_version) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.credential_revocations_stale;
        return;
    }
    held = std::move(list);
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.credential_revocations;
    }
    // A list refused by any role counts once.
    auto counted = std::make_shared<bool>(false);
    for (auto& [n, slot] : _slots) {
        if (is_net(*slot) && !slot->keys_pending) {
            slot->link->send_frame(mctp::VendorType::credential_revocations, held.frame,
                                   [this, counted](const auto& r) {
                                       if (!r && !*counted) {
                                           *counted = true;
                                           const std::scoped_lock lock{_inbox_mutex};
                                           ++_stats.credential_revocations_refused;
                                       }
                                   });
        }
    }
}

auto HelmDaemon::count_cell_key_refusal(const std::expected<void, LinkError>& r) -> void {
    // unsupported: a role run without a cell, which delegates nothing.
    if (!r &&
        (r.error().code != LinkErrc::refused || r.error().status != oar::Status::unsupported)) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.cell_key_frames_refused;
    }
}

auto HelmDaemon::keep_cell_key(CellKeyFrame& frame) -> void {
    const CellKeyFrame* kept = nullptr;
    if (frame.revocations) {
        if (_cell_revocations && frame.order <= _cell_revocations->order) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.cell_key_frames_stale;
            return;
        }
        _cell_revocations = std::move(frame);
        kept = &*_cell_revocations;
    } else {
        auto it = _cell_certificates.find(frame.cell_key_id);
        if (it != _cell_certificates.end() && frame.order <= it->second.order) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.cell_key_frames_stale;
            return;
        }
        auto& slot = _cell_certificates[frame.cell_key_id];
        slot = std::move(frame);
        kept = &slot;
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.cell_key_frames;
    }
    if (_config.on_cell_key) {
        _config.on_cell_key(kept->frame);
    }
    _router.set_cell_keys(cell_key_frames());
    for (auto& [n, slot] : _slots) {
        if (slot->link) {
            count_cell_key_refusal(slot->link->cell_key(kept->frame));
        }
    }
}

auto HelmDaemon::cell_key_frames() const -> std::vector<std::vector<std::byte>> {
    std::vector<std::vector<std::byte>> out;
    out.reserve(_cell_certificates.size() + 1);
    if (_cell_revocations) {
        out.push_back(_cell_revocations->frame);
    }
    for (const auto& [id, certificate] : _cell_certificates) {
        out.push_back(certificate.frame);
    }
    return out;
}

auto HelmDaemon::send_cell_keys(SlotState& slot) -> void {
    // The list first, so a revoked certificate never verifies a frame in
    // between; then each certificate.
    if (_cell_revocations) {
        count_cell_key_refusal(slot.link->cell_key(_cell_revocations->frame));
    }
    for (const auto& [id, certificate] : _cell_certificates) {
        count_cell_key_refusal(slot.link->cell_key(certificate.frame));
    }
}

auto HelmDaemon::forward_notice(const proto::FrameNotice& notice) -> void {
    // Not kept for a role whose sideband reopens: a role that missed a
    // stream notice asks for a snapshot through its stream_status
    // (design "VPC streams").
    // An edge_mapping frame is for the edge roles (task 19); every other
    // kind is for the network roles.
    const auto body = proto::encode_frame_notice(notice);
    const bool edge = notice.kind == proto::FrameKind::edge_mapping;
    if (edge) {
        _edges.on_notice(notice.sequence_or_version);  // its frame never passes helm
    }
    std::uint64_t refused = 0;
    for (auto& [n, slot] : _slots) {
        const bool to_slot = edge ? is_edge_role(*slot) : is_net_role(*slot);
        if (to_slot && (!body || !slot->link->frame_notice(*body))) {
            ++refused;
        }
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++_stats.frame_notices;
    _stats.frame_notices_refused += refused;
}

auto HelmDaemon::forward_stream(StreamFrame& stream) -> void {
    // Forwarded in arrival order (send_frame keeps one type in order) and
    // not kept: a role that missed a frame finds the gap and asks for a
    // snapshot through stream_status (task 9). Holding the newest
    // snapshot for replay is the StreamApplier's design, not helm's yet.
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.vpc_streams;
    }
    auto counted = std::make_shared<bool>(false);  // a frame refused by any role counts once
    for (auto& [n, slot] : _slots) {
        if (is_net_role(*slot)) {
            slot->link->send_frame(mctp::VendorType::vpc_stream, stream.frame,
                                   [this, counted](const auto& r) {
                                       if (!r && !*counted) {
                                           *counted = true;
                                           const std::scoped_lock lock{_inbox_mutex};
                                           ++_stats.vpc_streams_refused;
                                       }
                                   });
        }
    }
}

auto HelmDaemon::keep_edge_group(EdgeGroupFrame& group) -> void {
    // One own group per server: a frame for another group moves the server
    // (Requirement 8.6), one for the same group must be newer. Peer groups
    // (task 15, edge servers only) are kept one per group, newest.
    const EdgeGroupFrame* kept = nullptr;
    if (group.peer) {
        const auto it = _peer_edge_groups.find(group.group_id);
        const bool stale =
            it != _peer_edge_groups.end() && group.group_version <= it->second.group_version;
        if (stale || (it == _peer_edge_groups.end() && _peer_edge_groups.size() >= 256)) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.edge_groups_stale;
            return;
        }
        const auto id = group.group_id;
        kept = &(_peer_edge_groups[id] = std::move(group));
    } else {
        if (_edge_group && _edge_group->group_id == group.group_id &&
            group.group_version <= _edge_group->group_version) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.edge_groups_stale;
            return;
        }
        _edge_group = std::move(group);
        kept = &*_edge_group;
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.edge_groups;
    }
    auto counted = std::make_shared<bool>(false);  // refused by any role counts once
    for (auto& [n, slot] : _slots) {
        if (is_net(*slot)) {
            slot->link->send_frame(mctp::VendorType::edge_group, kept->frame,
                                   [this, counted](const auto& r) {
                                       // unsupported: a role built before task 14.
                                       if (!r && !*counted &&
                                           (r.error().code != LinkErrc::refused ||
                                            r.error().status != oar::Status::unsupported)) {
                                           *counted = true;
                                           const std::scoped_lock lock{_inbox_mutex};
                                           ++_stats.edge_groups_refused;
                                       }
                                   });
        }
    }
}

auto HelmDaemon::send_edge_group(SlotState& slot) -> void {
    if (!is_net(slot)) {
        return;
    }
    if (_edge_group) {
        send_edge_group_frame(slot, _edge_group->frame);
    }
    for (const auto& [id, g] : _peer_edge_groups) {
        send_edge_group_frame(slot, g.frame);
    }
}

auto HelmDaemon::send_edge_group_frame(SlotState& slot, const std::vector<std::byte>& frame)
    -> void {
    if (const auto r = slot.link->edge_group(frame);
        !r &&
        (r.error().code != LinkErrc::refused || r.error().status != oar::Status::unsupported)) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.edge_groups_refused;
    }
}

auto HelmDaemon::send_credentials(SlotState& slot) -> void {
    if (!is_net(slot)) {
        return;
    }
    std::uint64_t credential_refused = 0;
    const auto& vtep = slot.inventory->vtep;
    slot.credential_held.reset();
    if (const auto it = _credentials.find(vtep);
        it != _credentials.end() && _keyring.public_key(vtep) == it->second.credential.public_key) {
        if (slot.link->vtep_credential(it->second.frame)) {
            slot.credential_held = it->second.credential.public_key;
        } else {
            ++credential_refused;
        }
    }
    // A new sideband: sent whole, like the other replays.
    std::uint64_t lists_refused = 0;
    for (const auto& [cell, list] : _revocations) {
        if (!slot.link->credential_revocations(list.frame)) {
            ++lists_refused;
        }
    }
    if (credential_refused != 0 || lists_refused != 0) {
        const std::scoped_lock lock{_inbox_mutex};
        _stats.vtep_credentials_refused += credential_refused;
        _stats.credential_revocations_refused += lists_refused;
    }
}

auto HelmDaemon::forward_peers(const PeersFrame& peers) -> void {
    // Kept even with no role for the VTEP attached yet: provision() hands
    // it over when the role's sideband opens.
    // Counted once every role it went to has answered (a large set is a
    // bulk transfer, so that can be a few passes later).
    struct Outcome {
        std::size_t pending{1};  // the loop below holds one until it is done
        bool forwarded{false};
        bool refused{false};
    };
    auto outcome = std::make_shared<Outcome>();
    const auto settle = [this, outcome] {
        if (--outcome->pending != 0) {
            return;
        }
        const std::scoped_lock lock{_inbox_mutex};
        if (outcome->refused) {
            ++_stats.tunnel_peer_sets_refused;
        } else if (outcome->forwarded) {
            ++_stats.tunnel_peer_sets_forwarded;
        } else {
            ++_stats.tunnel_peer_sets_held;
        }
    };
    if (_keyring.store_peers(peers.peers, peers.frame) == PeersOutcome::stored) {
        for (auto& [n, slot] : _slots) {
            if (!is_net(*slot) || slot->keys_pending ||
                !std::ranges::equal(slot->inventory->vtep, peers.peers.vtep)) {
                continue;  // a role still waiting for its key gets the set with it
            }
            ++outcome->pending;
            slot->link->send_frame(mctp::VendorType::tunnel_peers, peers.frame,
                                   [outcome, settle](const auto& r) {
                                       (r ? outcome->forwarded : outcome->refused) = true;
                                       settle();
                                   });
        }
    }
    settle();
}

auto HelmDaemon::rotate_tunnel_key(const proto::RotateVtepKey& request) -> void {
    oar::Vtep vtep{};
    const auto outcome = _keyring.rotate(request.slot, request.key_epoch, &vtep);
    bool failed = !outcome;
    if (outcome && *outcome == RotateOutcome::rotated) {
        for (auto& [n, slot] : _slots) {
            if (!is_net(*slot) || slot->keys_pending ||
                !std::ranges::equal(slot->inventory->vtep, vtep)) {
                continue;  // a role waiting for its key gets the new one when provisioned
            }
            if (!_keyring.deliver_rotation(*slot->link, vtep, _config.tunnel_key_grace)) {
                // The role still has the old key; provisioning sends the new
                // one (without grace) on the next check.
                slot->keys_pending = true;
                failed = true;
            }
        }
    }
    const std::scoped_lock lock{_inbox_mutex};
    if (failed) {
        ++_stats.tunnel_rotations_failed;
    } else if (*outcome == RotateOutcome::stale) {
        ++_stats.tunnel_rotations_stale;
    } else {
        ++_stats.tunnel_rotations;
    }
}

auto HelmDaemon::poll_health(SlotState& slot) -> void {
    if (!is_net(slot)) {
        slot.health.reset();
        return;
    }
    auto h = slot.link->health();
    if (h) {
        slot.health = *h;
    }
    // A failed request leaves the last answer: the sequencer, not this
    // poll, decides when a board is lost.
}

// ---- enrollment ---------------------------------------------------------------

// Storage roles and network roles (fleet-scale-networking task 10: the
// bulk channel's client certificate) enroll alike.
auto HelmDaemon::enrolls(const SlotState& slot) -> bool {
    return slot.link && slot.inventory && oar::enrolls(slot.inventory->role);
}

auto HelmDaemon::poll_identity(SlotState& slot) -> void {
    if (!enrolls(slot)) {
        return;
    }
    auto asked = slot.link->cert_request();
    if (!asked || asked->csr.empty() || asked->role != slot.inventory->role) {
        return;  // unsupported, nothing wanted, or a role that changed its story
    }
    if (asked->csr == slot.reported_csr && now() < slot.reported_at + _config.identity_retry) {
        return;  // already with the controller
    }
    const auto role = [&] {
        switch (asked->role) {
            case oar::Role::hold:
                return proto::StorageRole::hold;
            case oar::Role::khold:
                return proto::StorageRole::khold;
            case oar::Role::net:
            case oar::Role::edge:
                // The edge role is oar-net in edge mode (fleet-scale-
                // networking task 19): the same certificate profile.
                return proto::StorageRole::net;
            default:
                return proto::StorageRole::initiator;
        }
    }();
    proto::CertRequest request{.slot = slot.number, .role = role, .csr = std::move(asked->csr)};
    if (!proto::detail::check_body(request)) {
        return;  // not a DER request: the controller would refuse the report
    }
    slot.reported_csr = request.csr;
    slot.reported_at = now();
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.cert_requests;
    }
    report(std::move(request));
}

auto HelmDaemon::deliver_certificate(const proto::RoleCertificate& certificate) -> void {
    auto* slot = slot_state(certificate.slot);
    const bool taken =
        slot != nullptr && enrolls(*slot) && slot->link->role_certificate(certificate.chain);
    if (taken) {
        slot->reported_csr.clear();  // a later request is a renewal: report it
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++(taken ? _stats.role_certificates : _stats.role_certificates_refused);
}

// ---- block volumes ------------------------------------------------------------

auto HelmDaemon::is_hold(const SlotState& slot) -> bool {
    return slot.link && slot.inventory && slot.inventory->role == oar::Role::hold;
}

auto HelmDaemon::count_refusal(const std::expected<void, LinkError>& r) -> void {
    if (!r) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.hold_refused;
    }
}

auto HelmDaemon::forward_config(ConfigFrame& config) -> void {
    // The roles refuse an older epoch themselves; keeping only the newest
    // bounds the replay.
    auto [it, added] = _volume_configs.try_emplace(config.volume_id);
    if (!added && it->second.epoch > config.epoch) {
        return;
    }
    it->second = std::move(config);
    // A network volume attached (or attachable) here goes to the storage
    // roles too, so a live attachment follows its epochs.
    const bool attached_here = _router.on_replica_config(it->second.frame);
    for (auto& [n, slot] : _slots) {
        if (is_hold(*slot)) {
            count_refusal(slot->link->replica_config(it->second.frame));
        } else if (attached_here && is_blk(*slot)) {
            count_blk_refusal(slot->link->replica_config(it->second.frame));
        }
    }
}

auto HelmDaemon::is_blk(const SlotState& slot) -> bool {
    return slot.link && slot.inventory && slot.inventory->role == oar::Role::blk;
}

auto HelmDaemon::count_blk_refusal(const std::expected<void, LinkError>& r) -> void {
    if (!r) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.blk_configs_refused;
    }
}

auto HelmDaemon::forward_op(const OpFrame& op) -> void {
    for (auto& [n, slot] : _slots) {
        if (is_hold(*slot)) {
            count_refusal(slot->link->volume_op(op.frame));
        }
    }
}

auto HelmDaemon::forward_grant(const proto::LeaseGrant& grant) -> void {
    for (auto& [n, slot] : _slots) {
        if (is_hold(*slot)) {
            count_refusal(
                slot->link->lease_grant({.volume_id = grant.volume_id, .epoch = grant.epoch}));
        }
    }
}

auto HelmDaemon::replay_configs(SlotState& slot) -> void {
    if (!is_hold(slot)) {
        return;
    }
    for (const auto& [volume, config] : _volume_configs) {
        count_refusal(slot.link->replica_config(config.frame));
    }
}

auto HelmDaemon::take_hold_reports() -> void {
    for (auto& [n, slot] : _slots) {
        const bool blk = is_blk(*slot);
        const bool khold = is_khold(*slot);
        if (!is_hold(*slot) && !blk && !khold) {
            continue;
        }
        const auto wanted = [&](const proto::ReportBody& body) {
            return blk ? blk_kind(body) : (khold ? khold_kind(body) : hold_kind(body));
        };
        auto taken = slot->link->hold_reports(max_reports_per_pass);
        if (!taken) {
            continue;  // tried again next pass (or a role without reports); it keeps them
        }
        for (const auto& bytes : *taken) {
            auto rep = proto::decode_report(bytes);
            if (rep && (blk || khold) && wanted(rep->body)) {
                // The role does not know its data-plane slot; helm does.
                std::visit(
                    [&]<typename T>(T& b) {
                        if constexpr (std::is_same_v<T, proto::VolumeFault> ||
                                      std::is_same_v<T, proto::AttachmentStatus> ||
                                      std::is_same_v<T, proto::GroupStatus> ||
                                      std::is_same_v<T, proto::Capacity> ||
                                      std::is_same_v<T, proto::GroupFault>) {
                            b.slot = n;
                        }
                    },
                    rep->body);
            }
            if (!rep || !wanted(rep->body)) {
                const std::scoped_lock lock{_inbox_mutex};
                ++_stats.hold_reports_dropped;
                continue;
            }
            {
                const std::scoped_lock lock{_inbox_mutex};
                ++_stats.hold_reports;
            }
            report(std::move(rep->body));  // renumbered by the controller session
        }
    }
}

// ---- khold --------------------------------------------------------------------

auto HelmDaemon::is_khold(const SlotState& slot) -> bool {
    return slot.link && slot.inventory && slot.inventory->role == oar::Role::khold;
}

auto HelmDaemon::count_layout_refusal(const std::expected<void, LinkError>& r) -> void {
    if (!r) {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.volume_layouts_refused;
    }
}

auto HelmDaemon::forward_layout(LayoutFrame& layout) -> void {
    const auto it = _layouts.find(layout.volume_id);
    bool was_member = false;
    bool was_attached = false;
    if (it != _layouts.end()) {
        // The roles refuse an older epoch themselves; keeping only the
        // newest bounds the replay, and an identical resend changes nothing.
        if (it->second.epoch > layout.epoch ||
            (it->second.epoch == layout.epoch && it->second.frame == layout.frame)) {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.volume_layouts_stale;
            return;
        }
        was_member = it->second.member;
        was_attached = it->second.attached;
    }
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.volume_layouts;
    }
    // A layout that drops this server still goes to the roles that had the
    // volume: it is how they learn to let it go.
    const bool to_khold = layout.member || was_member;
    const bool to_blk = layout.attached || was_attached;
    for (auto& [n, slot] : _slots) {
        if ((to_khold && is_khold(*slot)) || (to_blk && is_blk(*slot))) {
            slot->link->send_frame(mctp::VendorType::volume_layout, layout.frame,
                                   [this](const auto& r) { count_layout_refusal(r); });
        }
    }
    if (!layout.member && !layout.attached) {
        if (it != _layouts.end()) {
            _layouts.erase(it);
        }
        return;
    }
    _layouts[layout.volume_id] = std::move(layout);
}

auto HelmDaemon::replay_layouts(SlotState& slot) -> void {
    const bool khold = is_khold(slot);
    const bool blk = is_blk(slot);
    for (const auto& [volume, layout] : _layouts) {
        if ((khold && layout.member) || (blk && layout.attached)) {
            count_layout_refusal(slot.link->volume_layout(layout.frame));
        }
    }
}

auto HelmDaemon::forward_self_test(const proto::SelfTest& request) -> void {
    std::uint64_t started = 0;
    std::uint64_t refused = 0;
    for (auto& [n, slot] : _slots) {
        if (!is_khold(*slot) ||
            (request.scope == proto::SelfTestScope::slot && n != request.slot)) {
            continue;
        }
        ++(slot->link->self_test() ? started : refused);
    }
    if (started == 0 && refused == 0) {
        refused = 1;  // no khold role there to ask
    }
    const std::scoped_lock lock{_inbox_mutex};
    _stats.self_tests += started;
    _stats.self_tests_refused += refused;
}

auto HelmDaemon::apply_map(MapFrame& map) -> void {
    // Applied once every network role has taken it; a large map is a bulk
    // transfer, so that can be a few passes later.
    struct Outcome {
        std::size_t pending{1};  // the loop below holds one until it is done
        bool any{false};
        bool all_ok{true};
        std::uint32_t vni{0};
        std::uint64_t version{0};
    };
    auto outcome = std::make_shared<Outcome>();
    outcome->vni = map.vni;
    outcome->version = map.map_version;
    const auto settle = [this, outcome] {
        if (--outcome->pending != 0) {
            return;
        }
        const bool applied = outcome->any && outcome->all_ok;
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++(applied ? _stats.maps_applied : _stats.maps_refused);
        }
        if (applied) {
            _router.on_map_applied(outcome->vni, outcome->version);
        }
    };
    for (auto& [n, slot] : _slots) {
        if (!slot->link || !slot->inventory || slot->inventory->role != oar::Role::net) {
            continue;
        }
        outcome->any = true;
        ++outcome->pending;
        slot->link->send_frame(mctp::VendorType::map_update, map.frame,
                               [outcome, settle](const auto& r) {
                                   outcome->all_ok = outcome->all_ok && r.has_value();
                                   settle();
                               });
    }
    settle();
}

auto HelmDaemon::report(proto::ReportBody body) -> void {
    if (_reports) {
        _reports(std::move(body));
    }
}

auto HelmDaemon::slot_state(SlotNumber slot) -> SlotState* {
    const auto it = _slots.find(slot);
    return it == _slots.end() ? nullptr : it->second.get();
}

auto HelmDaemon::read_identity(SlotState& slot) -> void {
    if (_config.identity == nullptr) {
        return;
    }
    auto id = slot.link->role_identity();
    if (id) {
        _config.identity->set_slot(slot.number, slot.inventory->role, *id);
        slot.identity_read = true;
        return;
    }
    const bool refused = id.error().code == LinkErrc::refused;
    if (refused) {
        slot.identity_read = true;  // no identity to give: settled all the same
    }
    // A role with no identity configured answers unsupported: it is left
    // out of the report rather than counted as a failure. Anything else is
    // a failure, and a slot that did not answer is asked again when its
    // sideband next opens.
    if (refused && id.error().status == oar::Status::unsupported) {
        return;
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++_stats.identity_failures;
}

auto HelmDaemon::report_identity() -> void {
    // A server being decommissioned is leaving: its identity is cleared,
    // not reported or baselined again.
    if (_config.identity == nullptr || _decommission || _decommissioned) {
        return;
    }
    const bool settled =
        std::ranges::all_of(_slots, [](const auto& entry) { return entry.second->identity_read; });
    auto update = _config.identity->poll(settled);
    if (!update) {
        return;
    }
    report(std::move(update->report));
    if (update->changed) {
        // Requirement 6.2: the controller decides what a change means.
        report(proto::HostFaultReport{
            .code = proto::FaultCode::hardware_changed, .slot = 0xFF, .detail = 0});
    }
    const std::scoped_lock lock{_inbox_mutex};
    ++_stats.identity_reports;
    if (update->changed) {
        ++_stats.hardware_changes;
    }
}

auto HelmDaemon::attach(SlotState& slot) -> bool {
    detach(slot);
    auto binding = _connect ? _connect(slot.number) : std::unexpected(BindingError::disconnected);
    std::expected<oar::Inventory, LinkError> inv = std::unexpected(LinkError{});
    if (binding) {
        slot.binding = std::move(*binding);
        slot.link = std::make_unique<OarLink>(*slot.binding, slot.config);
        inv = slot.link->function_inventory();
    }
    if (!inv) {
        detach(slot);
        // Reported once per failure streak, retried on every check.
        if (!slot.pending) {
            report(proto::HostFaultReport{
                .code = proto::FaultCode::device_lost, .slot = slot.number, .detail = 0});
        }
        slot.pending = true;
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.sideband_failures;
        }
        return false;
    }
    if (inv->role == oar::Role::blk && _config.card_gate != nullptr &&
        !_config.card_gate->blk_allowed()) {
        // Requirement 1.2: no oar-blk without the crypto extensions (or on
        // a card that does not serve at all). Not retried as pending: the
        // card will not grow them before its next boot.
        detach(slot);
        // A card that does not serve has already reported why; the slot
        // fault names the missing crypto only when that is the reason.
        if (!slot.card_refused && _config.card_gate->serve()) {
            report(proto::HostFaultReport{
                .code = proto::FaultCode::card_no_crypto, .slot = slot.number, .detail = 0});
            slot.card_refused = true;
        }
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.card_blk_refused;
        return false;
    }
    slot.pending = false;
    slot.inventory = *inv;
    read_identity(slot);
    send_cell_keys(slot);       // before any frame a cell key signed
    slot.reported_csr.clear();  // a restarted role's request is reported afresh
    slot.health.reset();
    provision_tunnel(slot);  // network roles: before any NIC is prepared on it
    send_edge_group(slot);   // network and edge roles: their edge peers
    poll_identity(slot);
    if (inv->role == oar::Role::hold) {
        replay_configs(slot);  // a hold role has no functions for the router
        return true;
    }
    if (inv->role == oar::Role::khold) {
        replay_layouts(slot);  // nor has a khold role
        return true;
    }
    if (inv->role == oar::Role::edge) {
        // Nor has an edge role: it gets the kept edge table and is polled,
        // and its bulk channel's state is reported (task 19).
        _edges.add_slot(slot.number, slot.port);
        _stream_status.add_slot(slot.number, slot.port);
        return true;
    }
    replay_vpc_configs(slot);        // before the router can prepare a NIC here
    replay_security_policies(slot);  // likewise: an enforced NIC must find its rules
    replay_metadata(slot);           // the records of NICs plugged here, in NIC ID order
    replay_storage_access(slot);     // and their storage target ports
    if (inv->role == oar::Role::net) {
        // Every kept group policy before the router can prepare a NIC here.
        _groups.add_slot(slot.number, slot.port);
        _security_usage.add_slot(slot.number, slot.port);
        _nat_usage.add_slot(slot.number, slot.port);
        _stream_status.add_slot(slot.number, slot.port);
    }
    send_image_stores(slot);  // blk roles: before an image volume is prepared
    replay_layouts(slot);     // blk roles: before an attach can need one
    // What the role still serves for a VM: kept, not cleaned, when helm
    // restarted under running guests (task 12). A role that predates the
    // request, or fails it, has its functions cleaned as before.
    std::vector<oar::HeldFunction> held;
    if (auto h = slot.link->held_functions(); h) {
        held = std::move(*h);
    }
    if (!held.empty() && _config.on_functions_held) {
        _config.on_functions_held(slot.number, held.size());
    }
    _router.add_slot(slot.number, slot.port, *inv, held);
    if (is_blk(slot)) {
        for (const auto frame : _router.network_configs()) {
            count_blk_refusal(slot.link->replica_config(frame));
        }
    }
    return true;
}

auto HelmDaemon::detach(SlotState& slot) noexcept -> void {
    _groups.remove_slot(slot.number);
    _security_usage.remove_slot(slot.number);
    _nat_usage.remove_slot(slot.number);
    _stream_status.remove_slot(slot.number);
    _edges.remove_slot(slot.number);
    slot.link.reset();
    slot.binding.reset();
    slot.keys_pending = false;
    slot.health.reset();
}

auto HelmDaemon::on_slot_ready(SlotNumber slot) -> void {
    if (auto* state = slot_state(slot)) {
        (void)attach(*state);
    }
}

auto HelmDaemon::on_slot_recovered(SlotNumber slot) -> void {
    auto* state = slot_state(slot);
    if (state == nullptr) {
        return;
    }
    // The role restarted: its old sideband is gone. Functions the router
    // already knows keep their state; slot_power_cycled cleans the faulted
    // ones once the sideband is back.
    if (attach(*state)) {
        _router.slot_power_cycled(slot);
    }
    if (_config.on_slot_change) {
        _config.on_slot_change(slot, true);
    }
}

auto HelmDaemon::on_slot_faulted(SlotNumber slot) -> void {
    auto* state = slot_state(slot);
    if (state == nullptr) {
        return;
    }
    detach(*state);
    state->pending = false;  // powered off: nothing to retry until it recovers
    if (_config.on_slot_change) {
        _config.on_slot_change(slot, false);
    }
    report(
        proto::HostFaultReport{.code = proto::FaultCode::device_lost, .slot = slot, .detail = 0});
}

auto HelmDaemon::on_role_lost(SlotNumber slot) -> void {
    auto* state = slot_state(slot);
    if (state == nullptr) {
        return;
    }
    // hull has already reported the loss; attach() does not again while
    // the slot is pending.
    detach(*state);
    state->pending = true;
    state->replay = true;
    const std::scoped_lock lock{_inbox_mutex};
    ++_stats.roles_lost;
}

auto HelmDaemon::on_sideband_dropped(SlotState& slot) -> void {
    // The board's end of the sideband closed while the sequencer still
    // reads the slot as ready: a pulled cable, or a board that reopened its
    // sideband without restarting. Without this the dead link stayed
    // attached and every request on it failed until the board died
    // (harbor-virt-on-virt task 10). The role kept its state, so this only
    // dials again: no power cycle and no replay. Nor a device_lost to
    // hull: the functions still carry the guests' traffic; only helm's
    // control of them waits for the redial.
    detach(slot);
    slot.pending = true;
    {
        const std::scoped_lock lock{_inbox_mutex};
        ++_stats.sidebands_dropped;
    }
    if (_config.on_sideband_dropped) {
        _config.on_sideband_dropped(slot.number);
    }
}

auto HelmDaemon::check() -> void {
    _sequencer.check();
    for (auto& [n, slot] : _slots) {
        if (slot->binding && slot->binding->gone()) {
            on_sideband_dropped(*slot);
        }
        // A slot attached late may hold functions that faulted while its
        // sideband was unreachable; clean them now that it answers. A role
        // hull replaced starts empty: what was attached through it is
        // prepared and keyed again.
        if (slot->pending && _sequencer.health(n) == SlotHealth::ready && attach(*slot)) {
            _router.slot_power_cycled(n);
            if (std::exchange(slot->replay, false)) {
                _router.replay_attachments(n);
            }
        }
        if (slot->keys_pending) {
            provision_tunnel(*slot);
        }
        poll_health(*slot);
        poll_credential(*slot);
    }
}

auto HelmDaemon::publish() -> void {
    auto inv = _router.inventory();
    for (const auto& [n, slot] : _slots) {
        if (is_net(*slot)) {
            proto::VtepAddress v{};
            std::ranges::copy(slot->inventory->vtep, v.begin());
            if (std::ranges::find(inv.vteps, v) == inv.vteps.end()) {
                inv.vteps.push_back(v);
            }
            // A network role that cannot carry traffic as planned degrades
            // the host; the router's own verdict (faulted functions) stands
            // if it is worse.
            if (slot->health && slot->health->state != oar::HealthState::ok &&
                inv.health == proto::Health::ok) {
                inv.health = proto::Health::degraded;
            }
        }
    }
    _keyring.fill(inv);
    // Certified: the role took a credential for the key it holds now, and
    // that credential has not expired.
    const auto unix_now = now_unix();
    for (const auto& [n, slot] : _slots) {
        if (!is_net(*slot) || !slot->credential_held || slot->keys_pending) {
            continue;
        }
        const auto& vtep = slot->inventory->vtep;
        const auto held = _credentials.find(vtep);
        if (held == _credentials.end() ||
            held->second.credential.public_key != *slot->credential_held ||
            held->second.credential.not_after <= unix_now) {
            continue;
        }
        proto::VtepAddress v{};
        std::ranges::copy(vtep, v.begin());
        const auto at = std::ranges::find(inv.vteps, v);
        if (at == inv.vteps.end() || inv.tunnels.size() != inv.vteps.size()) {
            continue;
        }
        auto& t = inv.tunnels[static_cast<std::size_t>(at - inv.vteps.begin())];
        if (t.public_key == *slot->credential_held) {
            t.flags |= proto::tunnel_flag_certified;
        }
    }
    // Each network role's NIC budget, from its last stream_status reading
    // (fleet-scale-networking task 9).
    for (const auto& [n, slot] : _slots) {
        const proto::StreamStatus* const reading =
            is_net(*slot) && slot->inventory ? _stream_status.reading(n) : nullptr;
        if (reading == nullptr || inv.tunnels.size() != inv.vteps.size()) {
            continue;
        }
        proto::VtepAddress v{};
        std::ranges::copy(slot->inventory->vtep, v.begin());
        if (const auto at = std::ranges::find(inv.vteps, v); at != inv.vteps.end()) {
            inv.tunnels[static_cast<std::size_t>(at - inv.vteps.begin())].nic_budget =
                reading->role.nic_entries.budget;
        }
    }
    // Read before the inventory goes out: the session sends this reading
    // right behind it.
    std::optional<proto::BootCache> cache;
    if (_config.boot_cache) {
        cache = _config.boot_cache();
    }
    bool changed = false;
    {
        const std::scoped_lock lock{_snapshot_mutex};
        _boot_cache = cache;
        changed = inv.vteps != _snapshot.vteps || inv.tunnels != _snapshot.tunnels ||
                  inv.health != _snapshot.health;
        _snapshot = inv;
    }
    if (changed) {
        {
            const std::scoped_lock lock{_inbox_mutex};
            ++_stats.inventory_reports;
        }
        report(std::move(inv));
    }
}

}  // namespace ak::helm
