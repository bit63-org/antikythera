// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// KvmHost: hull-agent's loop body on `kvm` (.kiro/specs/helm-kvm-guests/
// task 5b, Requirements 3, 5 and 10; design "hull's helm supervisor",
// "Mailbox and sidebands").
//
// On a host with a helm card the mailbox is a device that is always
// there. On `kvm` it is a vsock port of whichever helm guest is active,
// so the mailbox, and every sideband, follow promotion:
//
//   - On HelmPromoted, everything joined to the previous active guest is
//     dropped and hull listens on the new guest's mailbox port
//     (`<vsock socket>_1024`) and on one sideband port per software board
//     (`_1025` + the board's index in hull.conf), and on nothing else, so
//     a standby reaches no socket at all.
//   - A connection on the mailbox port becomes a VsockLink under an
//     EthernetTransport numbered with the promotion's epoch, and a new
//     MailboxClient over it: its attach() says hello, then the agent's
//     usual agent_restarted, because this helm cannot know what the last
//     one left. The sequence floor is the agent's and outlives every
//     guest, so a command relayed to a fenced guest's helm cannot be
//     replayed through the next.
//   - A connection on a sideband port is joined to its board's
//     SOCK_SEQPACKET socket (SidebandRelay).
//   - helm's heartbeats reach the supervisor (note_heartbeat), which
//     fences an active guest that misses them; a guest whose VMM exits is
//     fenced too. On HelmFenced of the active guest the mailbox and the
//     sidebands close at once: the next active guest gets fresh ones.
//   - Tenants start only once a guest is active and the agent has seen a
//     signed command (VmSupervisor's start gate on tenants_allowed()).
//   - A board restart is replugged under its tenants and reported as
//     HOST_FAULT device_lost, as on any board. Events with no helm to take
//     them are dropped: a helm that connects later hears agent_restarted
//     and asks hull for its VMs, as after any agent restart.
//   - A relayed host_power order (HullPower) is stepped after the mailbox
//     answered it.
//   - The group's state (HelmSupervisor::status(), with the boards'
//     restarts) goes to helm as a helm_group_status body in
//     HELM_GROUP_STATUS pieces after each connection and whenever it
//     changes, for helm to report (Requirement 10.8).
//   - The planned handover (Requirement 10.6, design "Planned handover"):
//     while the supervisor wants a standby image it does not hold, the
//     active guest is asked for it (HANDOVER_ASKED send_image) and its
//     image port (helm/image_stream.hpp) is listened on; an image that
//     arrives whole and verifies is staged with the supervisor. While a
//     handover waits, the active guest is asked to hand over
//     (HANDOVER_ASKED hand_over); its HELM_HANDOVER goes to the
//     supervisor. Each is asked once per connection.
//   - With storage VMs (set_storage_vms), they are stepped before the
//     tenants, so a tenant's storage function finds its storage VM's
//     latest state, and their sidebands follow promotion like the boards'
//     (hull/storage_vm_host.hpp).
//
// Provisioned from helm (.kiro/specs/hull-host-agent/ Requirement 12,
// task 13c; design "Where a cardless host's frame comes from"). With
// `server-id mailbox` the agent has no frame when it starts, so before it
// builds anything that needs one it runs HelmFrameFetch (below) on the
// helm group alone: it follows promotion as KvmHost does, attaches a
// MailboxClient with server ID 0 (which refuses every command) so the
// guest's heartbeats are heard, and asks the active guest for this boot's
// content in chunks. The agent then measures the frame into PCR 15,
// decodes it, plans the service VMs from its layout, and hands the
// guest's mailbox connection to KvmHost with adopt(). From then on every
// connection is numbered with the frame's boot epoch (KvmHostConfig::
// boot_epoch), not the promotion's, so a helm that connects later finds
// this boot's epoch in the hello and spends none; and after
// agent_restarted each connection is told PROVISIONED, so whichever
// guest is active renews its attestation once PCR 15 is final.
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "helm/vsock_link.hpp"
#include "hull/drive_notes.hpp"
#include "hull/ethernet_transport.hpp"
#include "hull/helm_image_receiver.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/sequence_tracker.hpp"
#include "hull/sideband_relay.hpp"
#include "hull/signature_verifier.hpp"

namespace ak::hull {

class BoardSupervisor;
class CellKeyReceiver;
class HelmSupervisor;
class HullPower;
class ServiceVmHost;
class StorageVmHost;
class GuestSidebands;
class VmSupervisor;

struct KvmHostConfig {
    helm::mailbox::ServerId server_id{0};
    // Each board's sideband socket, in hull.conf's board order: board i is
    // reached on vsock port helm_sideband_vsock_port + i.
    std::vector<std::filesystem::path> board_sidebands;
    std::chrono::milliseconds resend{EthernetTransport::default_resend};
    // One line per change in the helm group and its mailbox (a guest
    // promoted or fenced, the mailbox listening and connected), for
    // hull-agent's console: harbor's kvm mode and an operator read the
    // group's state there (task 12). Empty: nothing is logged.
    std::function<void(const std::string&)> log;
    // Provisioned from helm (task 13c): the frame's boot epoch, whose low
    // 32 bits number every mailbox connection instead of the promotion's
    // epoch, and the PROVISIONED event each connection is told after
    // agent_restarted. Unset: the promotion's epoch and no event.
    std::optional<std::uint64_t> boot_epoch;
    std::optional<helm::mailbox::Provisioned> provisioned;
    // The planned handover (task 5b): where helm guest images taken by the
    // image stream go (a directory the helm VMMs may read), and the helm
    // image keys they must verify under. Either unset: a standby image
    // hull does not hold is never asked for.
    std::filesystem::path image_dir;
    const SignatureVerifier* image_keys{nullptr};
};

struct KvmHostStats {
    std::uint64_t promotions{0};
    std::uint64_t mailbox_connections{0};
    std::uint64_t mailbox_closes{0};  // the guest hung up or broke the framing
    std::uint64_t heartbeats{0};      // passed to the supervisor
    std::uint64_t sideband_connections{0};
    std::uint64_t sideband_failures{0};  // the board's socket refused
    std::uint64_t listen_failures{0};
    std::uint64_t board_restarts{0};
    std::uint64_t storage_vm_restarts{0};  // exits, fences and planned restarts
    std::uint64_t service_vm_restarts{0};  // exits, fences and stops
    std::uint64_t group_statuses{0};       // helm_group_status bodies sent to helm
    std::uint64_t images_asked{0};         // HANDOVER_ASKED send_image
    std::uint64_t images_staged{0};        // images the stream delivered and that verified
    std::uint64_t image_failures{0};       // streams that ended short or did not verify
    std::uint64_t handovers_asked{0};      // HANDOVER_ASKED hand_over
};

class KvmHost {
public:
    using Clock = std::chrono::steady_clock;

    // Every reference outlives the host. `boards`, `power` and `cell_keys`
    // may be null. Sets `tenants`' start gate.
    KvmHost(KvmHostConfig config, HelmSupervisor& helm, VmSupervisor& tenants,
            CommandHandler& handler, const SignatureVerifier& verifier, SequenceTracker& sequence,
            BoardSupervisor* boards = nullptr, HullPower* power = nullptr,
            CellKeyReceiver* cell_keys = nullptr);
    KvmHost(const KvmHost&) = delete;
    auto operator=(const KvmHost&) -> KvmHost& = delete;
    KvmHost(KvmHost&&) = delete;
    auto operator=(KvmHost&&) -> KvmHost& = delete;
    ~KvmHost();

    // One pass over everything (see above). Call it whenever any of fds()
    // is readable, and at least every timeout().
    auto step() -> void;

    // What the loop polls: every VMM's and board's pidfd, the listeners,
    // the links, the relays and the TPM proxies.
    [[nodiscard]] auto fds() const -> std::vector<int>;
    [[nodiscard]] auto timeout() const -> std::chrono::milliseconds;

    // The active guest's mailbox, once it has connected (tests, the
    // agent's log).
    [[nodiscard]] auto client() const noexcept -> const MailboxClient* { return _client.get(); }
    // The storage VMs to step and their sidebands, to join to the active
    // guest; null (the default) on a host without them. Both outlive the
    // host. Used only in a build with CONFIG_AK_HOST_STORAGE_VM.
    auto set_storage_vms(StorageVmHost* storage, GuestSidebands* sidebands) -> void {
        _storage = storage;
        _storage_sidebands = sidebands;
    }
    // The service VMs (hull-host-agent task 12), stepped after the storage
    // VMs; null (the default) on a host without them.
    auto set_service_vms(ServiceVmHost* service) -> void { _service = service; }
    [[nodiscard]] auto relays() const noexcept -> std::size_t { return _relays.size(); }
    [[nodiscard]] auto epoch() const noexcept -> std::uint32_t { return _epoch; }
    // HELM_DISK_BOOT goes here (not owned; null: answered unsupported).
    auto set_helm_disk_boot(HelmDiskBootHandler* handler) noexcept -> void { _disk_boot = handler; }
    // Takes over the active guest HelmFrameFetch found (task 13c): its
    // listener and its connection, as if this host had seen the promotion
    // and accepted the connection itself. Call once, after the setters,
    // before the first step().
    auto adopt(std::uint32_t promotion_epoch, const std::filesystem::path& vsock,
               std::unique_ptr<helm::VsockListener> listener, std::unique_ptr<helm::VsockLink> link)
        -> void;

    [[nodiscard]] auto stats() const noexcept -> const KvmHostStats& { return _stats; }

private:
    auto on_promoted(std::uint32_t epoch, const std::filesystem::path& vsock,
                     std::unique_ptr<helm::VsockListener> mailbox = nullptr) -> void;
    auto join_mailbox(std::unique_ptr<helm::VsockLink> link) -> void;
    auto drop_guest() -> void;
    auto note(const std::string& line) const -> void;
    auto accept_mailbox() -> void;
    auto accept_sidebands() -> void;
    auto service_mailbox() -> void;
    auto send_events() -> void;
    auto send_group_status() -> void;
    auto step_images() -> void;
    auto note_launches() -> void;

    KvmHostConfig _config;
    HelmSupervisor* _helm;
    VmSupervisor* _tenants;
    CommandHandler* _handler;
    const SignatureVerifier* _verifier;
    SequenceTracker* _sequence;
    BoardSupervisor* _boards;
    HullPower* _power;
    CellKeyReceiver* _cell_keys;
    HelmDiskBootHandler* _disk_boot{nullptr};
    StorageVmHost* _storage{nullptr};
    GuestSidebands* _storage_sidebands{nullptr};
    ServiceVmHost* _service{nullptr};

    std::uint32_t _epoch{0};
    std::unique_ptr<helm::VsockListener> _mailbox_listener;
    std::vector<std::unique_ptr<helm::VsockListener>> _sideband_listeners;  // per board
    // In this order so the client goes before the transport it points at,
    // and the transport before its link.
    std::unique_ptr<helm::VsockLink> _link;
    std::unique_ptr<EthernetTransport> _transport;
    std::unique_ptr<MailboxClient> _client;
    std::vector<std::unique_ptr<SidebandRelay>> _relays;
    std::optional<Clock::time_point> _heard;  // the transport's last heartbeat
    // The direct drives' console lines (each state change once).
    DriveNotes _drive_notes;
    // The helm_group_status body the active guest's connection was last
    // sent; empty until this connection has been sent one.
    std::vector<std::byte> _group_status_sent;
    // The planned handover (task 5b): the active guest's vsock socket, the
    // image port's listener and the stream on it while an image is wanted,
    // and what this connection has been asked already.
    std::filesystem::path _active_vsock;
    std::unique_ptr<helm::VsockListener> _image_listener;
    std::unique_ptr<HelmImageReceiver> _image_receiver;
    std::optional<proto::ImageDigest> _asked_image;
    std::optional<proto::ImageDigest> _asked_handover;
    // What the log has said of the group's launches, so a seat retrying
    // every second logs each new kind of failure once.
    std::uint64_t _launches_noted{0};
    std::uint64_t _failures_noted{0};
    std::string _failure_noted;
    KvmHostStats _stats;
};

// HelmFrameFetch: the agent's first phase on a host provisioned from
// helm (task 13c, above). Every pass, step() runs the helm group (exits,
// promotions, fences, heartbeats, the TPM proxies) and, on the active
// guest's connection, asks for chunk n of the content: chunk 0 first,
// the next as soon as one arrives, and the same one again every `resend`
// while unanswered. helm's "not yet" is asked again after `resend`; its
// "unprovisioned" (no server ID: the host has not enrolled) after
// `unprovisioned_retry`, meanwhile hull runs with server ID 0. A new
// connection (another guest promoted, or helm restarted) starts the
// transfer over from chunk 0, so chunks of two helms' frames are never
// put together. done() once the content is whole; then take() hands over
// the content and the connection.
struct HelmFrameFetchConfig {
    std::chrono::milliseconds resend{250};
    std::chrono::milliseconds unprovisioned_retry{std::chrono::seconds{5}};
    std::function<void(const std::string&)> log;
};

struct HelmFrameFetchStats {
    std::uint64_t connections{0};
    std::uint64_t requests{0};
    std::uint64_t chunks{0};
    std::uint64_t waiting{0};        // "not yet" answers
    std::uint64_t unprovisioned{0};  // "unprovisioned" answers
    std::uint64_t restarts{0};       // transfers begun again (a new connection or new content)
    std::uint64_t ignored{0};        // answers to a chunk not asked for
};

struct FetchedFrame {
    std::vector<std::byte> content;  // what helm sent: the frame (and nothing else, on kvm)
    std::uint32_t promotion_epoch{0};
    std::filesystem::path vsock;
    std::unique_ptr<helm::VsockListener> listener;
    std::unique_ptr<helm::VsockLink> link;
};

class HelmFrameFetch {
public:
    using Clock = std::chrono::steady_clock;

    // Every reference outlives the fetch. `verifier` and a sequence
    // tracker of its own back the server-ID-0 client, which refuses every
    // command before either is asked. `clock` stands in for the steady
    // clock in tests.
    HelmFrameFetch(HelmFrameFetchConfig config, HelmSupervisor& helm,
                   const SignatureVerifier& verifier,
                   std::function<Clock::time_point()> clock = {});
    HelmFrameFetch(const HelmFrameFetch&) = delete;
    auto operator=(const HelmFrameFetch&) -> HelmFrameFetch& = delete;
    HelmFrameFetch(HelmFrameFetch&&) = delete;
    auto operator=(HelmFrameFetch&&) -> HelmFrameFetch& = delete;
    ~HelmFrameFetch();

    auto step() -> void;
    [[nodiscard]] auto done() const noexcept -> bool { return _done; }
    // True while the active helm says it has no server ID for this host.
    [[nodiscard]] auto unprovisioned() const noexcept -> bool { return _unprovisioned; }
    // The content and the connection, once done(). Call once.
    [[nodiscard]] auto take() -> FetchedFrame;

    [[nodiscard]] auto fds() const -> std::vector<int>;
    [[nodiscard]] auto timeout() const -> std::chrono::milliseconds;
    [[nodiscard]] auto stats() const noexcept -> const HelmFrameFetchStats& { return _stats; }
    [[nodiscard]] auto client() const noexcept -> const MailboxClient* { return _client.get(); }

private:
    auto note(const std::string& line) const -> void;
    auto drop_guest() -> void;
    auto drop_connection() -> void;
    auto ask(Clock::time_point t) -> void;
    [[nodiscard]] auto now() const -> Clock::time_point;

    HelmFrameFetchConfig _config;
    HelmSupervisor* _helm;
    const SignatureVerifier* _verifier;
    std::function<Clock::time_point()> _clock;
    SequenceTracker _sequence{0};
    class RefuseAll;
    std::unique_ptr<RefuseAll> _refuse;

    std::uint32_t _promotion_epoch{0};
    std::filesystem::path _vsock;
    std::unique_ptr<helm::VsockListener> _listener;
    std::unique_ptr<helm::VsockLink> _link;
    std::unique_ptr<EthernetTransport> _transport;
    std::unique_ptr<MailboxClient> _client;
    std::optional<Clock::time_point> _heard;

    helm::mailbox_frame::ProvisionAssembly _assembly;
    std::uint32_t _number{0};
    std::optional<Clock::time_point> _next_ask;
    bool _done{false};
    bool _unprovisioned{false};
    HelmFrameFetchStats _stats;
};

}  // namespace ak::hull
