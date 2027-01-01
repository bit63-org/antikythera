// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/kvm_host.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <variant>

#include "helm/image_stream.hpp"
#include "hull/helm_supervisor.hpp"
#include "hull/hull_power.hpp"
#include "hull/software_board.hpp"
#include "hull/service_vm_host.hpp"
#if AK_HOST_STORAGE_VM
#include "hull/guest_sidebands.hpp"
#include "hull/storage_vm_host.hpp"
#endif
#include "hull/vm_supervisor.hpp"

namespace ak::hull {

namespace mb = helm::mailbox;
namespace fs = std::filesystem;

namespace {

// Cloud Hypervisor's hybrid vsock: the guest's connection to host port P
// arrives on the Unix socket "<vsock socket>_<P>".
auto port_socket(const fs::path& vsock, std::uint32_t port) -> std::string {
    return vsock.string() + "_" + std::to_string(port);
}

}  // namespace

KvmHost::KvmHost(KvmHostConfig config, HelmSupervisor& helm, VmSupervisor& tenants,
                 CommandHandler& handler, const SignatureVerifier& verifier,
                 SequenceTracker& sequence, BoardSupervisor* boards, HullPower* power,
                 CellKeyReceiver* cell_keys)
    : _config{std::move(config)},
      _helm{&helm},
      _tenants{&tenants},
      _handler{&handler},
      _verifier{&verifier},
      _sequence{&sequence},
      _boards{boards},
      _power{power},
      _cell_keys{cell_keys} {
    // The gate is asked while the client dispatches a command, so the
    // signed command being handled, the controller's first create-vm
    // included, opens it itself: noting it only after service() returned
    // refused that first create-vm with conflict (the harbor kvm latency
    // run's create-vm 1 did exactly that).
    _tenants->set_start_gate([this] {
        if (_client && _client->stats().signed_accepted > 0) {
            _helm->note_controller_signed();
        }
        return _helm->tenants_allowed();
    });
}

KvmHost::~KvmHost() {
    _tenants->set_start_gate({});
}

auto KvmHost::note(const std::string& line) const -> void {
    if (_config.log) {
        _config.log(line);
    }
}

auto KvmHost::drop_guest() -> void {
    _image_receiver.reset();
    _image_listener.reset();
    _asked_image.reset();
    _asked_handover.reset();
    _relays.clear();
    _client.reset();
    _transport.reset();
    _link.reset();
    _heard.reset();
    _mailbox_listener.reset();
    _sideband_listeners.clear();
#if AK_HOST_STORAGE_VM
    if (_storage_sidebands != nullptr) {
        _storage_sidebands->drop_guest();
    }
#endif
    if (_service != nullptr) {
        _service->drop_guest();
    }
}

namespace {

// A socket the guest's VMM connects to. The agent makes it as root, so
// its mode is opened up for the VMM's UID: the VM's run directory
// (0770, the agent's and the VM's group) is what keeps others out.
auto listen_for_guest(const fs::path& path) -> std::unique_ptr<helm::VsockListener> {
    auto listener = helm::VsockListener::listen(path);
    if (!listener || ::chmod(path.c_str(), 0666) != 0) {
        return nullptr;
    }
    return std::move(*listener);
}

}  // namespace

auto KvmHost::on_promoted(std::uint32_t epoch, const fs::path& vsock,
                          std::unique_ptr<helm::VsockListener> mailbox) -> void {
    drop_guest();
    ++_stats.promotions;
    _active_vsock = vsock;
    // Provisioned from helm (task 13c): every connection carries this
    // boot's epoch, so a helm finds it in the hello and spends none.
    _epoch = _config.boot_epoch ? static_cast<std::uint32_t>(*_config.boot_epoch) : epoch;
    if (!mailbox) {
        mailbox = listen_for_guest(port_socket(vsock, helm_mailbox_vsock_port));
    }
    if (!mailbox) {
        // The guest can never reach helm's mailbox: without heartbeats the
        // supervisor fences it and tries the next.
        ++_stats.listen_failures;
        note("helm mailbox: cannot listen on vsock port " +
             std::to_string(helm_mailbox_vsock_port));
        return;
    }
    _mailbox_listener = std::move(mailbox);
    for (std::size_t i = 0; i < _config.board_sidebands.size(); ++i) {
        auto listener = listen_for_guest(
            port_socket(vsock, helm_sideband_vsock_port + static_cast<std::uint32_t>(i)));
        if (!listener) {
            ++_stats.listen_failures;
        }
        _sideband_listeners.push_back(std::move(listener));
    }
#if AK_HOST_STORAGE_VM
    if (_storage_sidebands != nullptr) {
        _storage_sidebands->on_promoted(vsock);
    }
#endif
    if (_service != nullptr) {
        _service->on_promoted(vsock);
    }
}

auto KvmHost::adopt(std::uint32_t promotion_epoch, const fs::path& vsock,
                    std::unique_ptr<helm::VsockListener> listener,
                    std::unique_ptr<helm::VsockLink> link) -> void {
    on_promoted(promotion_epoch, vsock, std::move(listener));
    if (_mailbox_listener && link) {
        join_mailbox(std::move(link));
    }
}

auto KvmHost::join_mailbox(std::unique_ptr<helm::VsockLink> link) -> void {
    // A new connection replaces the last: the guest reconnected after
    // closing it (or after a bad length closed it).
    _client.reset();
    _transport.reset();
    _link = std::move(link);
    _group_status_sent.clear();  // a new connection hears the group's state again
    _asked_image.reset();        // and is asked again for what is still wanted
    _asked_handover.reset();
    ++_stats.mailbox_connections;
    _transport = std::make_unique<EthernetTransport>(*_link, _epoch, _config.resend);
    _client = std::make_unique<MailboxClient>(*_transport, _config.server_id, *_verifier,
                                              *_sequence, *_handler);
    _client->set_helm_group(_helm);
    _client->set_host_power(_power);
    _client->set_cell_keys(_cell_keys);
    _client->set_helm_disk_boot(_disk_boot);
    if (!_client->attach()) {
        _client.reset();
        _transport.reset();
        _link.reset();
        return;
    }
    note("helm mailbox: connected (connection " + std::to_string(_stats.mailbox_connections) + ")");
    (void)_client->send_event(
        mb::HostFault{.code = mb::FaultCode::agent_restarted, .slot = mb::no_slot, .detail = 0});
    if (_config.provisioned) {
        (void)_client->send_event(*_config.provisioned);
    }
    if (_service != nullptr) {
        _service->resend_states();
    }
    // Every direct drive's state (storage-vm-nvme Requirement 20.4), sent
    // with the tenants' events.
    _tenants->resend_drive_states();
}

auto KvmHost::accept_mailbox() -> void {
    if (!_mailbox_listener) {
        return;
    }
    while (auto link = _mailbox_listener->accept()) {
        join_mailbox(std::move(*link));
    }
}

auto KvmHost::accept_sidebands() -> void {
    for (std::size_t i = 0; i < _sideband_listeners.size(); ++i) {
        if (!_sideband_listeners[i]) {
            continue;
        }
        while (auto link = _sideband_listeners[i]->accept()) {
            auto relay = SidebandRelay::connect(std::move(*link), _config.board_sidebands[i]);
            if (!relay) {
                ++_stats.sideband_failures;  // the board is restarting: helm retries
                continue;
            }
            ++_stats.sideband_connections;
            _relays.push_back(std::move(*relay));
        }
    }
    std::erase_if(_relays, [](const std::unique_ptr<SidebandRelay>& r) { return !r->pump(); });
}

auto KvmHost::service_mailbox() -> void {
    if (!_client) {
        return;
    }
    while (_client->service()) {
        send_events();
    }
    if (_client->stats().signed_accepted > 0) {
        _helm->note_controller_signed();
    }
    if (const auto heard = _transport->last_heartbeat(); heard && heard != _heard) {
        _heard = heard;
        ++_stats.heartbeats;
        _helm->note_heartbeat();
    }
    if (_link->closed()) {
        ++_stats.mailbox_closes;
        _client.reset();
        _transport.reset();
        _link.reset();
        _heard.reset();
    }
}

auto KvmHost::note_launches() -> void {
    const auto& stats = _helm->stats();
    if (stats.launched != _launches_noted) {
        _launches_noted = stats.launched;
        _failure_noted.clear();
        note("helm guest VMM started (launch " + std::to_string(stats.launched) + ")");
    }
    if (stats.launch_failures == _failures_noted) {
        return;
    }
    _failures_noted = stats.launch_failures;
    const auto& f = _helm->last_launch_failure();
    std::string why = f ? std::string{to_string(f->error)} : std::string{"unknown"};
    if (f && !f->detail.empty()) {
        why += " (" + f->detail + ")";
    }
    if (f && f->sys_errno != 0) {
        why += ": " + std::string{std::strerror(f->sys_errno)};
    }
    if (why != _failure_noted) {
        _failure_noted = why;
        note("helm guest launch failed: " + why + ", retrying");
    }
}

auto KvmHost::send_group_status() -> void {
    if (!_client) {
        return;
    }
    auto body = proto::encode_helm_group_status_body(_helm->status(
        _boards != nullptr ? _boards->status() : std::vector<proto::SoftwareBoardStatus>{}));
    if (!body || *body == _group_status_sent) {
        return;  // unchanged (or, between a fence and a promotion, not reportable)
    }
    for (const auto& piece : mb::helm_group_status_chunks(*body)) {
        if (!_client->send_event(piece)) {
            return;  // tried again next pass: the body still differs
        }
    }
    _group_status_sent = std::move(*body);
    ++_stats.group_statuses;
}

auto KvmHost::step_images() -> void {
    if (!_client) {
        return;
    }
    if (const auto want = _helm->wanted_image()) {
        if (_asked_image != want) {
            _asked_image = want;  // once per connection, whatever happens next
            if (_config.image_dir.empty() || _config.image_keys == nullptr) {
                note("helm guest image " + proto::digest_hex(*want).substr(0, 16) +
                     " wanted, but this host takes no streamed images");
            } else {
                _image_receiver.reset();
                _image_listener =
                    listen_for_guest(port_socket(_active_vsock, helm::image_stream::vsock_port));
                if (!_image_listener) {
                    ++_stats.listen_failures;
                    note("helm image stream: cannot listen on vsock port " +
                         std::to_string(helm::image_stream::vsock_port));
                } else if (_client->send_event(mb::HandoverAsked{.op = mb::HandoverAsk::send_image,
                                                                 .image = *want})) {
                    ++_stats.images_asked;
                    note("helm guest image " + proto::digest_hex(*want).substr(0, 16) +
                         " asked of the active guest");
                }
            }
        }
        if (_image_listener) {
            while (auto link = _image_listener->accept()) {
                // A new connection replaces a stream that did not finish.
                _image_receiver = std::make_unique<HelmImageReceiver>(
                    std::move(*link), *want, _config.image_dir, *_config.image_keys);
            }
        }
        if (_image_receiver && _image_receiver->pump()) {
            if (_image_receiver->done()) {
                ++_stats.images_staged;
                _helm->stage_image(*want, _image_receiver->path());
                note("helm guest image " + proto::digest_hex(*want).substr(0, 16) + " staged (" +
                     std::to_string(_image_receiver->received()) + " bytes)");
                _image_listener.reset();
            } else {
                ++_stats.image_failures;
                note("helm image stream: " + _image_receiver->failed());
            }
            _image_receiver.reset();
        }
    } else {
        _image_receiver.reset();
        _image_listener.reset();
    }
    if (const auto to = _helm->handover_asked()) {
        if (_asked_handover != to && _client->send_event(mb::HandoverAsked{
                                         .op = mb::HandoverAsk::hand_over, .image = *to})) {
            _asked_handover = to;
            ++_stats.handovers_asked;
            note("helm guest asked to hand over to image " + proto::digest_hex(*to).substr(0, 16));
        }
    } else {
        _asked_handover.reset();
    }
}

auto KvmHost::send_events() -> void {
    for (const auto& e : _tenants->take_events()) {
        if (auto line = _drive_notes.note(e)) {
            note(*line);
        }
        if (_client) {
            (void)_client->send_event(e);
        }
    }
}

auto KvmHost::step() -> void {
    // 1. The group: exits, boots, promotions, replacements.
    _helm->poll();
    (void)_helm->check_heartbeats();
    note_launches();
    for (const auto& e : _helm->take_events()) {
        if (const auto* p = std::get_if<HelmPromoted>(&e)) {
            note("helm guest " + std::to_string(p->guest) + " active, mailbox epoch " +
                 std::to_string(p->epoch));
            on_promoted(p->epoch, p->vsock_socket);
        } else {
            const auto& f = std::get<HelmFenced>(e);
            note("helm guest " + std::to_string(f.guest) + " fenced" +
                 (f.was_active ? " (was active)" : ""));
            if (f.was_active) {
                drop_guest();  // nothing of the fenced guest's stays joined
            }
        }
    }
    _helm->pump_tpm();
    // 2. The boards: a restart is a re-plug under the tenants.
    if (_boards != nullptr) {
        _boards->poll();
        for (const auto& r : _boards->take_events()) {
            ++_stats.board_restarts;
            (void)_tenants->replug_board(r.board);
            if (_client) {
                (void)_client->send_event(host_fault_for(r));
            }
        }
    }
    // 3. The active guest's connections, then its commands.
    accept_mailbox();
    accept_sidebands();
    service_mailbox();
    step_images();
    // 4. The storage VMs, then the tenants, and a power order once its
    // answer is out.
#if AK_HOST_STORAGE_VM
    if (_storage != nullptr) {
        _storage->step();
        // Each storage VM that went down is a host fault for helm
        // (Requirement 7.6); one with no mailbox up is not told later.
        for (const auto& f : _storage->take_faults()) {
            ++_stats.storage_vm_restarts;
            note("storage VM in slot " + std::to_string(f.slot) + " down, restarting");
            if (_client) {
                (void)_client->send_event(f);
            }
        }
    }
#endif
    if (_service != nullptr) {
        _service->step();
        // Each service VM loss is a host fault (hull-host-agent 11.5).
        for (const auto& f : _service->take_faults()) {
            ++_stats.service_vm_restarts;
            note("service VM down (fault detail " + std::to_string(f.detail) + ")");
            if (_client) {
                (void)_client->send_event(f);
            }
        }
        // A drive's result with no mailbox up is lost; helm asks SERVICE_VM
        // status, sees the VM stopped rather than sanitizing, and asks again.
        for (const auto& e : _service->take_events()) {
            if (_client) {
                (void)_client->send_event(e);
            }
        }
        // Each VM's state (task 12e), taken only with a mailbox up so none
        // is lost; every VM's again after each connect.
        if (_client) {
            for (const auto& s : _service->take_states()) {
                (void)_client->send_event(s);
            }
        }
    }
    _tenants->poll_exits();
    _tenants->poll_detaches();
    _tenants->poll_replugs();
    (void)_tenants->poll_drives();
    // Storage functions whose controllers came up since their attach.
    if (const auto n = _tenants->poll_storage(); n > 0) {
        note(std::to_string(n) + " storage function attach(es) or boot(s) finished");
    }
    if (const auto why = _tenants->take_failure(); !why.empty()) {
        note(why);
    }
    send_events();
    send_group_status();
    if (_power != nullptr) {
        (void)_power->poll();
    }
}

auto KvmHost::fds() const -> std::vector<int> {
    std::vector<int> fds = _helm->exit_fds();
    const auto add = [&](const std::vector<int>& more) {
        fds.insert(fds.end(), more.begin(), more.end());
    };
    add(_helm->tpm_fds());
    add(_tenants->exit_fds());
    if (_boards != nullptr) {
        add(_boards->exit_fds());
    }
    if (_mailbox_listener) {
        fds.push_back(_mailbox_listener->fd());
    }
    for (const auto& l : _sideband_listeners) {
        if (l) {
            fds.push_back(l->fd());
        }
    }
    if (_link && _link->fd() >= 0) {
        fds.push_back(_link->fd());
    }
    if (_image_listener) {
        fds.push_back(_image_listener->fd());
    }
    if (_image_receiver) {
        fds.push_back(_image_receiver->fd());
    }
    for (const auto& r : _relays) {
        fds.push_back(r->guest_fd());
        fds.push_back(r->board_fd());
    }
#if AK_HOST_STORAGE_VM
    if (_storage != nullptr) {
        add(_storage->fds());
    }
#endif
    if (_service != nullptr) {
        add(_service->fds());
    }
    std::erase(fds, -1);
    return fds;
}

auto KvmHost::timeout() const -> std::chrono::milliseconds {
    // The mailbox resends on a short timer; the rest (launch retries,
    // heartbeats, a power order's grace, pending detaches) is coarser.
    const auto idle = _client ? _config.resend : std::chrono::milliseconds{250};
#if AK_HOST_STORAGE_VM
    auto t = _storage != nullptr ? _storage->timeout(idle) : idle;
#else
    auto t = idle;
#endif
    return _service != nullptr ? _service->timeout(t) : t;
}

// ---- HelmFrameFetch ------------------------------------------------------

// The server-ID-0 client's handler: never asked, since a hull with no
// server ID refuses every command before its handler (command_auth.cpp).
class HelmFrameFetch::RefuseAll final : public CommandHandler {
public:
    auto handle(const mb::Message& /*msg*/, const mb::Body& /*body*/) -> CommandOutcome override {
        return CommandOutcome{.status = mb::Status::conflict, .payload = {}};
    }
};

HelmFrameFetch::HelmFrameFetch(HelmFrameFetchConfig config, HelmSupervisor& helm,
                               const SignatureVerifier& verifier,
                               std::function<Clock::time_point()> clock)
    : _config{std::move(config)},
      _helm{&helm},
      _verifier{&verifier},
      _clock{std::move(clock)},
      _refuse{std::make_unique<RefuseAll>()} {}

HelmFrameFetch::~HelmFrameFetch() = default;

auto HelmFrameFetch::now() const -> Clock::time_point {
    return _clock ? _clock() : Clock::now();
}

auto HelmFrameFetch::note(const std::string& line) const -> void {
    if (_config.log) {
        _config.log(line);
    }
}

auto HelmFrameFetch::drop_connection() -> void {
    _client.reset();
    _transport.reset();
    _link.reset();
    _heard.reset();
    if (_assembly.next_chunk() != 0) {
        ++_stats.restarts;
    }
    _assembly = {};
    _next_ask.reset();
}

auto HelmFrameFetch::drop_guest() -> void {
    drop_connection();
    _listener.reset();
    _unprovisioned = false;
}

auto HelmFrameFetch::ask(Clock::time_point t) -> void {
    ++_stats.requests;
    _transport->send_provision_request(_assembly.next_chunk(), ++_number);
    _next_ask = t + _config.resend;
}

auto HelmFrameFetch::step() -> void {
    if (_done) {
        return;
    }
    _helm->poll();
    (void)_helm->check_heartbeats();
    for (const auto& e : _helm->take_events()) {
        if (const auto* p = std::get_if<HelmPromoted>(&e)) {
            note("helm guest " + std::to_string(p->guest) +
                 " active: asking it for this boot's provisioning frame");
            drop_guest();
            _promotion_epoch = p->epoch;
            _vsock = p->vsock_socket;
            _listener = listen_for_guest(port_socket(_vsock, helm_mailbox_vsock_port));
            if (!_listener) {
                note("helm mailbox: cannot listen on vsock port " +
                     std::to_string(helm_mailbox_vsock_port));
            }
        } else if (std::get<HelmFenced>(e).was_active) {
            note("helm guest " + std::to_string(std::get<HelmFenced>(e).guest) + " fenced");
            drop_guest();
        }
    }
    _helm->pump_tpm();
    if (_listener) {
        while (auto link = _listener->accept()) {
            drop_connection();
            ++_stats.connections;
            _link = std::move(*link);
            // Server ID 0 refuses every command; epoch 0 until the frame
            // gives this boot's.
            _transport = std::make_unique<EthernetTransport>(*_link, 0);
            _client = std::make_unique<MailboxClient>(*_transport, mb::no_server_id, *_verifier,
                                                      _sequence, *_refuse);
            if (!_client->attach()) {
                drop_connection();
                continue;
            }
            note("helm mailbox: connected (connection " + std::to_string(_stats.connections) +
                 "), server ID 0 until the frame arrives");
        }
    }
    if (!_client) {
        return;
    }
    while (_client->service()) {
    }
    if (const auto heard = _transport->last_heartbeat(); heard && heard != _heard) {
        _heard = heard;
        _helm->note_heartbeat();
    }
    const auto t = now();
    namespace mf = helm::mailbox_frame;
    for (const auto& f : _transport->take_provision_answers()) {
        switch (_assembly.offer(f)) {
            case mf::ProvisionAssembly::Step::waiting:
                ++_stats.waiting;
                break;
            case mf::ProvisionAssembly::Step::unprovisioned:
                ++_stats.unprovisioned;
                if (!_unprovisioned) {
                    note(
                        "helm has no server ID for this host yet (not enrolled): server ID 0, "
                        "asking again every " +
                        std::to_string(_config.unprovisioned_retry.count()) + " ms");
                }
                _unprovisioned = true;
                _next_ask = t + _config.unprovisioned_retry;
                break;
            case mf::ProvisionAssembly::Step::more:
                ++_stats.chunks;
                _unprovisioned = false;
                ask(t);  // the next chunk at once
                break;
            case mf::ProvisionAssembly::Step::restarted:
            case mf::ProvisionAssembly::Step::too_large:
                ++_stats.restarts;
                ask(t);
                break;
            case mf::ProvisionAssembly::Step::ignored:
                ++_stats.ignored;
                break;
            case mf::ProvisionAssembly::Step::done:
                ++_stats.chunks;
                _unprovisioned = false;
                _done = true;
                note("provisioning frame from helm (" + std::to_string(_assembly.content().size()) +
                     " bytes, " + std::to_string(_stats.chunks) + " chunk(s))");
                return;
        }
    }
    if (_link->closed()) {
        note("helm mailbox: closed");
        drop_connection();
        return;
    }
    if (!_next_ask || t >= *_next_ask) {
        ask(t);
    }
}

auto HelmFrameFetch::take() -> FetchedFrame {
    FetchedFrame out{.content = _assembly.content(),
                     .promotion_epoch = _promotion_epoch,
                     .vsock = _vsock,
                     .listener = std::move(_listener),
                     .link = nullptr};
    // The transport and client go; the connection stays for KvmHost, whose
    // own transport says hello again with this boot's epoch.
    _client.reset();
    _transport.reset();
    out.link = std::move(_link);
    return out;
}

auto HelmFrameFetch::fds() const -> std::vector<int> {
    std::vector<int> fds = _helm->exit_fds();
    const auto tpm = _helm->tpm_fds();
    fds.insert(fds.end(), tpm.begin(), tpm.end());
    if (_listener) {
        fds.push_back(_listener->fd());
    }
    if (_link && _link->fd() >= 0) {
        fds.push_back(_link->fd());
    }
    std::erase(fds, -1);
    return fds;
}

auto HelmFrameFetch::timeout() const -> std::chrono::milliseconds {
    if (!_client || !_next_ask) {
        return std::chrono::milliseconds{50};
    }
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(*_next_ask - now());
    return std::clamp(left, std::chrono::milliseconds{1}, std::chrono::milliseconds{250});
}

}  // namespace ak::hull
