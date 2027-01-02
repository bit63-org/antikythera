// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HelmDaemon: helm's event loop, wiring the ControllerLink, the
// CommandRouter, the PowerSequencer, the mailbox and one OarLink per slot
// into the running daemon (.kiro/specs/helm-control-plane/ design
// "Overview": an event loop around the device pool, the key store, the
// mapping table and the slot table, driven by the controller, mailbox and
// sideband channels).
//
// Threads. Everything that changes helm's state runs on the loop thread,
// the one that calls boot() and run(): the router, the device pool, the key
// store, the sequencer and every OarLink. Three things arrive from other
// threads and are queued for it:
//
//   on_envelope, on_map_update   ControllerLink's thread (ControllerSink).
//                                They run with the link's lock held, so
//                                they only copy and queue.
//   post_host_slot               the MailboxDevice's thread: a response or
//                                event slot hull wrote.
//
// and one thing is read from other threads: inventory(), the snapshot the
// ControllerSession sends on every connection. The loop republishes it after
// each pass, so the link never touches the router.
//
// Slots. When the sequencer reports a slot link-ready (on_slot_ready) the
// daemon opens its sideband (the SidebandConnector: a SocketBinding to the
// board process in harbor), reads the role's function inventory and
// registers it with the router (add_slot), which cleans every function
// before it joins the pool. A slot whose sideband cannot be opened, or
// whose inventory cannot be read, is reported as a host fault and retried
// on every check. A power-cycled slot (on_slot_recovered) restarted its
// role, so the sideband is reopened and the inventory re-read before the
// router cleans the slot's faulted functions (slot_power_cycled). A faulted
// slot's sideband is closed: requests for it fail as disconnected, which
// fails the commands and cleaning that need it.
//
// Mapping updates. helm verifies no signatures (controller-interface design
// "ControllerLink"): a MapUpdate frame goes unmodified to every net role,
// which verifies it before applying it. It is reported applied
// (CommandRouter::on_map_applied) once every connected net role accepted it.
//
// Tunnel keys (oar-net Requirement 5.2, helm design "Tunnel keys"). helm's
// TunnelKeyring holds one WireGuard key pair per VTEP. When a network
// role's sideband opens, helm makes its VTEP's pair (the first time) and
// provisions the role: the private key, then the newest controller peer
// set for the VTEP, so a restarted role gets both back. A role that
// cannot be provisioned is retried on every check; one that answers
// unsupported runs without a tunnel, and its VTEP's key pair is dropped so
// the inventory advertises no key for it. The public keys go into the
// inventory (TunnelKeyring::fill). A TunnelPeers frame from the controller
// is kept if it is newer than the one held for its VTEP and forwarded
// unmodified to that VTEP's role, which verifies it.
//
// Stable tunnel keys (fleet-scale-networking Requirement 1, task 1). The
// keyring derives each VTEP's pair from the KeyStore's secure element, the
// server ID and the slot's key epoch (DaemonConfig::key_epochs, loaded
// from helm's state file), so a helm restart provisions every role with
// the key it had. A controller rotate_vtep_key raises the slot's epoch
// (saved first) and, when a network role is attached there, delivers the
// new key with a tunnel_key_grace period in which the role keeps the old
// one; the inventory's new public key goes to the controller with the
// next publish. A rotation whose epoch cannot be saved changes nothing
// and is counted; the controller sends it again.
//
// VTEP credentials (fleet-scale-networking Requirement 2, task 2). On
// every check helm looks at each keyed network role: if it holds no
// credential for the VTEP's current public key, or the one it holds has
// less than a third of its life left, it reports a credential_request
// (slot, key epoch, VTEP, public key), again after identity_retry if no
// answer came, and at once after a rotation (the key changed). The
// controller's vtep_credential is kept per VTEP (the newest: later
// not_after, then higher serial) and forwarded unmodified to the VTEP's
// role when it certifies the key that role holds; the role verifies it.
// credential_revocations lists are kept per cell (highest list_version)
// and forwarded to every network role. A role whose sideband (re)opens
// gets its credential and every list right after its key. A VTEP whose
// role accepted a credential for its current key, still unexpired, is
// advertised `certified` in the inventory (task 4), which tells the
// controller it may stop sending that VTEP TunnelPeers.
//
// Cell keys (kythira fleet-cells Requirement 5). A cell_key_certificate
// is kept per certified key ID (the highest serial) and a
// cell_key_revocations list once (the highest list_version); each kept
// frame goes unmodified to every attached role, to helm's own verifier
// (DaemonConfig::on_cell_key) and to hull (CommandRouter::set_cell_keys,
// which sends hull everything again after it restarts), and a role whose sideband
// (re)opens gets them all before anything else, since a frame signed by a
// cell key verifies only once the certificate is in. Each receiver checks
// the root signature, its cell and the window itself; a role started
// without a cell answers unsupported, which is not counted as a refusal.
//
// Network health (oar-net Requirement 6, task 11). Every check helm asks
// each network role for its health; a degraded role (a peer VTEP down, a
// path that does not carry full-size frames, an unkeyed tunnel: the
// fault_code bits in net_role.hpp) makes the inventory's health degraded.
// Whenever the inventory's VTEPs, tunnel keys or health change, helm sends
// the controller a fresh inventory report, so a role that attaches or
// degrades after registration is not invisible until the next connection.
//
// VPC configuration (oar-net task 20, controller-interface Requirement
// 10). A VpcConfig frame goes unmodified to every attached net role, which
// verifies it. helm keeps the newest per VNI (by config_version; an older
// or equal one is not forwarded) and hands them all to a net role whose
// sideband (re)opens before the router registers its functions, so no NIC
// there is prepared under a missing gateway.
//
// Group policy and usage (Requirement 11, task 13). The daemon owns a
// GroupUsageReporter. A controller GroupPolicy frame is kept (the newest
// per VNI) and forwarded unmodified to every attached network role, which
// verifies it. A network role whose sideband (re)opens gets every kept
// frame before the router registers its functions, so no NIC on it is
// prepared under a missing policy. GroupMembers frames (task 14) are kept
// and forwarded the same way, after the policies. Every pass polls the
// reporter: each
// group_usage_interval, and on the pass after a network role cleaned a NIC
// function (a detach, whose final meter the role now holds), it reads every
// network role's meters and reports what moved as group_usage reports,
// which the ControllerSession resends until acknowledged (Requirement
// 11.3). A SecurityUsageReporter reads the security group meters on the
// same interval and detaches and reports them as security_usage reports
// (vpc-security-groups task 9). A NatUsageReporter reads every network
// role's NAT gateway meters each nat_usage_interval and reports what moved
// as nat_usage reports (vpc-internet-gateways task 8). A
// StreamStatusReporter reads every network role's stream_status each
// stream_status_interval and reports a changed reading as stream_status
// reports; the inventory carries each role's NIC budget from it
// (fleet-scale-networking task 9).
//
// Edge roles (vpc-internet-gateways task 6). An edge role is keyed,
// peered and credentialed like a network role, but has no functions, so
// the router never sees it. The daemon owns an EdgeFeed: controller
// EdgeMapping frames are queued for the loop and forwarded unmodified to
// every attached edge role; the feed keeps the newest complete snapshot
// and the deltas after it for a role whose sideband (re)opens. Every pass
// polls the feed, which reports each role's edge_applied status when it
// changes and its meters as edge_usage reports every
// edge_usage_interval.
//
// Instance metadata (Requirement 12, oar-net task 21). helm keeps the
// newest InstanceMetadata frame per NIC (by version) and never reads it.
// The record goes to the network role about to host the NIC, just before
// the prepare_function that plugs it (SlotPort::prepare_function), and
// again on every newer version while the NIC is plugged there. When the
// NIC's detach completes (a successful reset_nic_vf clean) the record is
// dropped. A net role whose sideband reopens gets the records of the NICs
// plugged on it before the router registers its functions. Sending a
// record only to the NIC's own role, rather than to every net role as for
// VpcConfig, keeps a role from holding records (with up to 16 KiB of user
// data each) for NICs it never hosts.
//
// Block volumes (.kiro/specs/block-volume-service/ task 12). ReplicaConfig
// and VolumeOp frames go unmodified to every hold role, which verifies
// them, and so do the controller's lease acknowledgements. helm keeps the
// newest config of each volume and hands them all again to a hold role
// whose sideband it (re)opens, so a restarted role catches up without the
// controller. Every report_interval it takes each hold role's queued
// reports and relays those of the kinds a hold role sends (replica
// status, volume faults, demotions, op outcomes, snapshot progress) to the
// controller; anything else is dropped and counted. A VolumeKey goes to
// the KeyStore, which opens it in the secure element and keeps it wrapped
// for the attachment it names (KeyStore::put_attachment_key); an ImageKey
// likewise, for the image volume it names (KeyStore::put_image_key, oar-blk
// task 15), until that volume's CREATE_VOLUME re-wraps it. A config
// whose attachments name this server also goes to the CommandRouter (which
// attaches the volume on ATTACH_VOLUME) and to every storage (blk) role,
// and again to a storage role whose sideband (re)opens.
//
// khold (kythira .kiro/specs/khold-block-service/ task 17). A khold role
// is a storage role with no functions, like hold. A VolumeLayout frame
// goes unmodified to every khold role when this server is a member or
// gateway of the volume, and to every blk role when one of the volume's
// attachments names this server; the roles verify it. helm keeps the
// newest epoch of each volume and hands those layouts again to a khold or
// blk role whose sideband (re)opens (before the router registers a blk
// role's functions, so an attach finds its layout), so a restarted role
// catches up without the controller. A layout that drops this server
// still goes to the roles that had the volume, so they learn they are
// out, and is then forgotten. An older or identical layout is dropped.
// A controller self_test goes to the khold role it names (or all of
// them), which measures its drives and link and reports the result as a
// capacity report. helm takes a khold role's queued reports with the
// hold roles' and relays the kinds it sends (group status, capacity,
// group faults, volume faults), stamping the role's slot in each.
//
// Enrollment. Every identity_interval, and as soon as its sideband opens,
// helm asks each storage role (blk, hold, khold) for its certificate request.
// A request it has not reported for that slot (or reported more than
// identity_retry ago) goes to the controller as a cert_request report; a
// role that wants nothing answers with none, and one that does not take
// part answers unsupported. The controller's role_certificate for a slot
// goes to that slot's role unmodified (the role checks it); once a role
// takes one, a later request from it (a renewal, the same bytes) is
// reported again.
//
// The daemon never powers anything off by itself: losing the controller
// leaves running VMs alone (Requirement 2.3), and stopping run() leaves the
// slots and the host as they are. shutdown() is the explicit power-off.

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stop_token>
#include <utility>
#include <variant>
#include <vector>

#include "helm/audit_log.hpp"
#include "helm/card_checks.hpp"
#include "helm/card_placement.hpp"
#include "helm/service_vm_layout_keeper.hpp"
#include "helm/card_slots.hpp"
#include "helm/card_status.hpp"
#include "helm/command_router.hpp"
#include "helm/controller_link.hpp"
#include "helm/decommission.hpp"
#include "helm/device_pool.hpp"
#include "helm/enrollment.hpp"
#include "helm/edge_feed.hpp"
#include "helm/group_usage.hpp"
#include "helm/nat_usage.hpp"
#include "helm/stream_status.hpp"
#include "helm/security_usage.hpp"
#include "helm/key_store.hpp"
#include "helm/mailbox.hpp"
#include "helm/oar_link.hpp"
#include "helm/hardware_identity.hpp"
#include "helm/helm_disk.hpp"
#include "helm/helm_disk_boot.hpp"
#include "helm/host_boot.hpp"
#include "helm/image_cache.hpp"
#include "helm/power_on.hpp"
#include "helm/standing_frames.hpp"
#include "helm/standing_set_keeper.hpp"
#include "helm/power_sequencer.hpp"
#include "helm/sealed_store.hpp"
#include "helm/sideband_binding.hpp"
#include "helm/time_floor.hpp"
#include "helm/tunnel_keyring.hpp"
#include "proto/envelope.hpp"
#include "proto/helm_group.hpp"
#include "proto/report.hpp"
#include "proto/tunnel_peers.hpp"

namespace ak::helm {

// One slot's sideband segment, as helm sees it.
struct SlotSideband {
    SlotNumber slot{0};
    LinkConfig link;
};

// Whether the host sees the boot function (.kiro/specs/server-provisioning/
// Requirement 4.2, design "Releasing the boot function"). helm shows it
// before every host release and hides it once hull's agent reports
// BOOT_RELEASED for the boot helm filled it for. A host that resets on its
// own (a panic, a reboot helm did not order) goes back to its firmware,
// which must find the function again: so helm also shows it again whenever
// the function has seen a host reset since helm last looked. On a board
// the control slot's function does both; harbor attaches the boot disk as
// a plain file and has none. Called on the loop thread only.
class BootFunctionControl {
public:
    BootFunctionControl() = default;
    BootFunctionControl(const BootFunctionControl&) = delete;
    auto operator=(const BootFunctionControl&) -> BootFunctionControl& = delete;
    BootFunctionControl(BootFunctionControl&&) = delete;
    auto operator=(BootFunctionControl&&) -> BootFunctionControl& = delete;
    virtual ~BootFunctionControl() = default;

    // Shows the function to the host (true) or hides it (false). False if
    // that could not be done.
    virtual auto set_presented(bool presented) -> bool = 0;
    // Resets the host has put the function through (its link reset or
    // PERST#), counted from any starting point; only changes matter.
    [[nodiscard]] virtual auto host_resets() -> std::uint64_t = 0;
};

struct DaemonConfig {
    using Clock = std::chrono::steady_clock;

    std::vector<SlotSideband> slots;
    RouterConfig router;
    SequencerConfig sequencer;  // `slots` is filled from DaemonConfig::slots
    // Longest the loop sleeps between router polls.
    std::chrono::milliseconds tick{std::chrono::milliseconds{50}};
    // How often the sequencer looks for lost links and unattached slots
    // are retried.
    std::chrono::milliseconds check_interval{std::chrono::seconds{1}};
    // How often hold roles' reports are taken (their lease requests ride
    // them, every lease_ms / 4).
    std::chrono::milliseconds report_interval{std::chrono::milliseconds{100}};
    // How often storage roles are asked for a certificate request, and
    // how long an unanswered one waits before it is reported again.
    std::chrono::milliseconds identity_interval{std::chrono::seconds{10}};
    std::chrono::milliseconds identity_retry{std::chrono::minutes{10}};
    // How often network roles' group meters are read and reported
    // (Requirement 11.2: at least every minute).
    std::chrono::milliseconds group_usage_interval{std::chrono::minutes{1}};
    // Edge roles (vpc-internet-gateways task 6): how often their status is
    // read (and reported when it changed), how often their meters are
    // read and reported (Requirement 10.1: at least every minute), and how
    // many bytes of mapping deltas helm keeps after the newest snapshot to
    // catch a restarted role up.
    std::chrono::milliseconds edge_status_interval{std::chrono::seconds{1}};
    std::chrono::milliseconds edge_usage_interval{std::chrono::minutes{1}};
    std::size_t edge_delta_bytes{std::size_t{64} << 20U};
    // How often host network roles' NAT gateway meters are read and
    // reported (vpc-internet-gateways design: every 10 seconds, so the
    // controller grants a block before the gateway's ports run out).
    std::chrono::milliseconds nat_usage_interval{std::chrono::seconds{10}};
    // How often network roles' stream_status is read (fleet-scale-networking
    // design "Observability": every second, a changed reading reported at
    // most once per interval per role).
    std::chrono::milliseconds stream_status_interval{std::chrono::seconds{1}};
    // Each slot's tunnel key epoch (helm's state file; empty: all 1, kept
    // in memory), and how long a network role keeps its old key after a
    // rotation (Requirement 1.3: 10 minutes).
    KeyEpochs key_epochs;
    std::chrono::seconds tunnel_key_grace{std::chrono::minutes{10}};
    // Each cell key certificate or revocation list helm keeps, for helm's
    // own verifier (the roles and hull get them regardless).
    std::function<void(std::span<const std::byte>)> on_cell_key;
    // Credential validity is in Unix seconds. Empty: system_clock::now.
    std::function<std::chrono::system_clock::time_point()> wall_clock;
    // How often network roles are asked whether their snooped joins
    // changed (one small message each when they did not).
    std::chrono::milliseconds membership_interval{std::chrono::seconds{1}};
    // Items waiting for the loop; more are dropped and counted. Only a loop
    // stuck far longer than any timeout fills it.
    std::size_t max_inbox{4096};
    // Keeps the power-on policy (.kiro/specs/cold-start/ Requirement 3):
    // power_policy records from the controller go to it. Null: they are
    // dropped and counted. Not owned; must outlive the daemon.
    PowerPolicyKeeper* power_policy{nullptr};
    // Called on the loop thread with each power_policy the keeper kept. On
    // a BlueField card the BMC's AC recovery delay follows it
    // (bluefield2-control-card Requirement 3.5). Empty: nothing more.
    std::function<void(const proto::PowerPolicy&)> on_power_policy;
    // Keeps the standing set (cold-start Requirement 4.1-4.3): standing_set
    // records go to it, and expect_standing() starts its instances. Null:
    // records are dropped and counted. Not owned; must outlive the daemon.
    StandingSetKeeper* standing_set{nullptr};
    // Keeps the network frames of the standing NICs (cold-start Requirement
    // 5.2): every map, VPC configuration, instance metadata and peer set
    // is offered to it, and expect_standing() replays what it holds. Null:
    // nothing is kept across a power loss. Not owned.
    StandingFrames* standing_frames{nullptr};
    // Raised by the time_floor of every kept power policy and standing set
    // (cold-start Requirement 7.1). Null: not tracked. Not owned.
    TimeFloor* time_floor{nullptr};
    // The hull images in the sealed store (cold-start Requirement 2): a
    // kept power policy's keep_image promotes one to LKG (2.3). Null: no
    // image is ever promoted. Not owned.
    ImageCache* images{nullptr};
    // Verifies the controller's signature on the records helm acts on
    // alone with the controller present (host_power; server-provisioning
    // Requirement 3.1). Null: they are refused. Not owned.
    const RecordVerifier* controller_keys{nullptr};
    // The hardware identity (server-provisioning Requirement 6): each
    // slot's role is asked for its board identity when its sideband
    // opens, and a hardware_identity report goes out whenever the identity
    // changes, with a hardware_changed host fault when it no longer
    // matches the enrollment baseline. Null: no identity reports. Not owned.
    HardwareIdentityTracker* identity{nullptr};
    // Keeps the controller's boot_image assignment (cold-start Requirement
    // 2.1). Null: boot_image records are dropped and counted. Not owned.
    BootImageKeeper* boot_images{nullptr};
    // Fills the boot function before every host release (server-
    // provisioning Requirement 4, cold-start Requirement 2.1). Null: the
    // host boots whatever its boot function already holds. Not owned.
    HostBooter* host_booter{nullptr};
    // With a host_booter: how long hull's agent has to announce itself
    // (HOST_FAULT agent_restarted) after the host is released before helm
    // reboots the host once onto another image (Requirement 2.4). Zero:
    // never (no mailbox to hear the agent on).
    std::chrono::milliseconds host_start_timeout{std::chrono::seconds{120}};
    // With a host_booter: helm restarted in place (its power marker was
    // already there), so the host may still run the boot an earlier helm
    // made. The first fill takes that boot (HostBooter::resume) instead of
    // spending a new epoch, and the host start is not watched: hull's
    // agent is up already and will not announce itself again
    // (bluefield2-control-card task 12). With no boot to resume, helm
    // boots as on a power return.
    bool resume_host_boot{false};
    // With a host_booter: shows and hides the boot function (Requirement
    // 4.2). Null: helm only records BOOT_RELEASED (harbor). Not owned.
    BootFunctionControl* boot_function_control{nullptr};
    // Called on the loop thread after every attempt to fill the boot
    // function, including the fallback reboot.
    std::function<void(const std::expected<HostBoot, HostBootFailure>&)> on_host_boot;
    // Called on the loop thread after a scheduled boot (schedule_boot).
    std::function<void(const BootResult&)> on_boot;
    // Called on the loop thread when the sequencer recovers or faults a
    // slot after boot (`recovered` false: faulted), for helm's log.
    std::function<void(SlotNumber, bool recovered)> on_slot_change;
    // Called on the loop thread when a powered slot's sideband closed under
    // helm (the board's end went away, the board did not): helm dials it
    // again on this and every later check until it answers.
    std::function<void(SlotNumber)> on_sideband_dropped;
    // Called on the loop thread when a slot's role says it still serves
    // functions for VMs (helm restarted under running guests;
    // bluefield2-control-card task 12), with how many: helm keeps them.
    std::function<void(SlotNumber, std::size_t held)> on_functions_held;
    // Called on the loop thread for each card image assignment (boot_image
    // kind card): the assignment's verdict when it was not kept, else what
    // card_updater did with it; and for a keep_image that named the
    // card's running slot, whether it is now the primary. For helm's log.
    std::function<void(const std::expected<CardUpdateResult, PolicyVerdict>&)> on_card_image;
    std::function<void(bool primary)> on_card_kept;
    // Called on the loop thread for each card_placement record (task 12):
    // the keeper's verdict, when kept this card's part from its next boot
    // on, and whether that part reached AkPlacement. For helm's log.
    std::function<void(PolicyVerdict, std::optional<CardRunAs> next, bool written)>
        on_card_placement;
    // The boot cache's state (cold-start Requirement 8.2), read on the loop
    // thread at construction and before every publish; boot_cache() hands
    // the newest to other threads. Empty: no boot_cache reports.
    std::function<proto::BootCache()> boot_cache;
    // helm's enrollment state (server-provisioning task 2). Until it is
    // enrolled, under the server ID the router is configured with, the
    // host stays in reset and every envelope, frame and key record is
    // dropped (Requirement 1.1, 2.4); a decommission moves it through
    // decommissioning back to unenrolled. Null: helm acts as enrolled.
    // Not owned.
    Enrollment* enrollment{nullptr};
    // Keeps a decommission in progress (server-provisioning Requirement
    // 5.5) so the next boot resumes it (load_decommission). Null: a power
    // loss part-way leaves it to the controller to send again. Not owned.
    SealedStore* store{nullptr};
    // How long the storage roles have, from the start of the media step,
    // to answer for their drives; a drive not answered for by then is
    // reported failed (to be destroyed) and the decommission goes on.
    std::chrono::milliseconds sanitize_timeout{std::chrono::hours{12}};
    // Called on the loop thread once a decommission has reported
    // identity_cleared: the caller removes helm's TLS keys and stored
    // server ID, destroys the sealed store, closes the link and stops
    // (Requirement 5.4). Empty: the decommission record is removed from
    // the store and the daemon stays decommissioned.
    std::function<void()> on_decommissioned;
    // The BlueField card's checks on this card boot
    // (bluefield2-control-card Requirements 1 and 2, task 2). Unless it
    // serves, the host stays parked (never released) and host slots are
    // dropped; without the crypto extensions an oar-blk role is not
    // attached. Each failed check is reported once as a host fault. Null:
    // no card (harbor's QEMU rig, the backplane). Not owned.
    const CardGate* card_gate{nullptr};
    // The host's BIOS through its BMC and the policy it must match
    // (Requirement 3.2, task 3). Both set: a signed host_firmware_apply
    // stages the differing attributes for the next boot, but only while
    // firmware_apply_open (helm enrolled on this card boot: "at
    // enrollment only"). The check itself is the card gate's. Not owned.
    HostBios* host_bios{nullptr};
    // The host's power through its BMC on a BlueField card (Requirement
    // 3.3, task 4). With a card_gate, host_power is a card's: `on` is
    // refused with use_redfish_driver (helm runs only while the host
    // does), `hold` parks the host (restarting it into its firmware when
    // it was released), `cycle` restarts it through the BMC, and `off`
    // reports, calls before_host_off (flush the link and the sealed
    // store), and only then shuts the host down (ForceOff with force).
    // Null: hold parks without a restart; cycle and off are refused.
    HostPower* card_power{nullptr};
    std::function<void()> before_host_off;
    // On `kvm` (helm-kvm-guests Requirement 9, task 11) helm runs in one
    // of hull's guests and cannot power its own host: `on` is refused
    // with use_redfish_driver, `hold` needs no tenant VM and only marks
    // the host held, and `cycle` and `off` go to hull as HOST_POWER, the
    // controller's own signed frame. hull's answer is the outcome; on
    // `ok` helm calls before_host_off, because hull stops the helm group
    // a few seconds later. If hull does not answer within the command
    // timeout, relay_fallback (the host's BMC, when there is one) does it:
    // the outcome is reported and before_host_off called first, then a
    // GracefulShutdown (ForceOff with force) or a reset. Not owned.
    bool relay_host_power{false};
    // On `kvm` (helm-kvm-guests Requirements 10.6 and 11.1): a verified
    // helm_group record newer than the one kept is kept (in `store` as
    // helm_group_object, when there is one) and relayed to hull as
    // HELM_GROUP, again after each of hull's agent restarts and at start,
    // because hull keeps the group it applied in memory only. Off: every
    // helm_group is refused and counted.
    bool relay_helm_group{false};
    HostPower* relay_fallback{nullptr};
    // The card's own image (bluefield2-control-card task 6): boot_image
    // records of kind card go to card_images (a keeper of kind card) and
    // then card_updater, which writes the inactive eMMC slot; keep_image
    // naming the running slot's digest promotes it. Null: card images
    // are refused and counted. boot() reads the slots. Not owned.
    BootImageKeeper* card_images{nullptr};
    CardUpdater* card_updater{nullptr};
    // A kvm host's helm disk (helm-kvm-guests tasks 10 and 5b): boot_image
    // records of kind hull go to boot_images and of kind helm_guest to
    // helm_guest_images; once both hold an assignment, helm_disk writes
    // the pair to the inactive slot. keep_image naming the running slot's
    // digests promotes it. disk_boot is the boot entries through hull:
    // helm reads them at boot (again every few seconds until hull answers)
    // and only then boots helm_disk. Null: helm guest images are refused
    // and counted. Not owned.
    // storage_vm_images (storage-vm-nvme task 6) keeps boot_image records
    // of kind storage_vm; once it holds one, every slot helm_disk writes
    // carries that storage VM image with the pair. Null: storage VM
    // images are refused and counted, and slots carry none.
    // service_vm_images (hull-host-agent task 12e-2) are a storage host's,
    // one keeper per service in slot_services order, each keeping
    // boot_image records of kind service_vm for its service; the slots
    // carry every service VM image held. Null: that service's images are
    // refused and counted.
    HelmDiskUpdater* helm_disk{nullptr};
    BootImageKeeper* helm_guest_images{nullptr};
    BootImageKeeper* storage_vm_images{nullptr};
    // The image stores every blk role is given when its sideband comes up
    // (storage-vm-nvme task 6d; helm.conf's image-store lines, read by
    // load_image_stores). Empty: none are sent, and a role keeps the
    // stores it was started with. Not owned; holds secret keys.
    const oar::ImageStores* image_stores{nullptr};
    std::array<BootImageKeeper*, proto::max_service_vms> service_vm_images{};
    RelayedBootControl* disk_boot{nullptr};
    // A kvm host's BMC boot order (helm-kvm-guests task 10d): after each
    // of hull's answers that names a new primary slot, helm puts that
    // slot's entry, then the other's, first in the BMC's BootOrder too,
    // for firmware that rebuilds its efivars from its own settings.
    // Null: efivars only. Not owned.
    HostBootOrder* boot_order{nullptr};
    std::chrono::seconds card_fetch_timeout{300};
    // The planned handover on kvm (helm-kvm-guests task 5b, design
    // "Planned handover"). hull asks for a helm guest image by digest:
    // when it is helm_guest_images' assignment, stream_helm_image gets
    // that assignment's descriptor, to fetch the image and send it on
    // hull's image port (helm/image_stream.hpp) off the daemon's thread.
    // hull asks to hand over: before_handover runs (flush the controller
    // link and the sealed store, as before a power-off), then
    // HELM_HANDOVER goes to hull, which stops this guest. Either null:
    // that ask is counted and ignored (hull stops the guest after its
    // handover timeout anyway).
    std::function<void(std::vector<std::byte> descriptor)> stream_helm_image;
    std::function<void()> before_handover;
    // The card's health (bluefield2-control-card task 8): with
    // card_status, helm reports card_status (kind 40) on change and once
    // a minute; its slots default to card_updater's. card_watchdog is
    // petted from every poll(). Not owned.
    std::optional<CardStatusConfig> card_status;
    CardWatchdog* card_watchdog{nullptr};
    // card_placement records (task 9) go to card_placement, which keeps
    // the newest and sets this card's part for its next boot. Null: they
    // are refused and counted. Not owned.
    CardPlacementKeeper* card_placement{nullptr};
    // service_vm_layout records (hull-host-agent task 13b) go to
    // service_layouts, which keeps the newest for the next host boot's
    // frame. Null: they are refused and counted. Not owned.
    ServiceVmLayoutKeeper* service_layouts{nullptr};
    // Called on every pass of the loop, on its thread (kvm: the
    // KvmProvisioner's step). Empty: nothing.
    std::function<void()> on_loop{};
    const HostFirmwarePolicy* firmware_policy{nullptr};
    bool firmware_apply_open{false};
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
};

struct DaemonStats {
    std::uint64_t envelopes{0};
    std::uint64_t host_slots{0};
    std::uint64_t map_updates{0};
    std::uint64_t maps_applied{0};
    std::uint64_t maps_refused{0};         // a net role refused it, or no net role is attached
    std::uint64_t vpc_configs{0};          // kept: newer than the last for the VNI
    std::uint64_t vpc_configs_stale{0};    // not newer: dropped
    std::uint64_t vpc_configs_refused{0};  // a net role refused or missed one
    // Security policies (vpc-security-groups Requirement 5.4).
    std::uint64_t security_policies{0};          // kept: newer than the last for the VNI
    std::uint64_t security_policies_stale{0};    // not newer: dropped
    std::uint64_t security_policies_refused{0};  // a net role refused or missed one
    // Instance metadata records (Requirement 12).
    std::uint64_t instance_metadata{0};          // kept: newer than the last for the NIC
    std::uint64_t instance_metadata_stale{0};    // not newer: dropped
    std::uint64_t instance_metadata_refused{0};  // the NIC's net role refused or missed one
    std::uint64_t instance_metadata_dropped{0};  // removed when the NIC's detach completed
    std::uint64_t inbox_dropped{0};
    std::uint64_t sideband_failures{0};  // a slot's sideband or inventory could not be read
    std::uint64_t roles_lost{0};  // hull replaced a slot's role: dialled again, then replayed
    std::uint64_t sidebands_dropped{0};  // a live slot's sideband closed: dialled again
    // Block volumes.
    std::uint64_t replica_configs{0};  // received from the controller
    std::uint64_t volume_ops{0};
    std::uint64_t lease_grants{0};
    std::uint64_t hold_refused{0};          // a hold role refused or missed a frame or grant
    std::uint64_t hold_reports{0};          // relayed to the controller (hold and blk roles)
    std::uint64_t hold_reports_dropped{0};  // undecodable, or of a kind that role never sends
    std::uint64_t volume_keys{0};           // opened and kept (KeyStore::put_attachment_key)
    std::uint64_t volume_keys_refused{0};   // did not open, stale, or too many
    std::uint64_t image_keys{0};            // opened and kept (KeyStore::put_image_key)
    std::uint64_t image_keys_refused{0};    // did not open, or too many
    std::uint64_t blk_configs_refused{0};   // a storage role refused a network volume's config
    // khold.
    std::uint64_t volume_layouts{0};             // kept: newer than the last for the volume
    std::uint64_t volume_layouts_stale{0};       // older or identical: dropped
    std::uint64_t volume_layouts_refused{0};     // a khold or blk role refused or missed one
    std::uint64_t self_tests{0};                 // started on a khold role
    std::uint64_t self_tests_refused{0};         // refused, missed, or no khold role in that slot
    std::uint64_t cert_requests{0};              // storage role requests reported to the controller
    std::uint64_t role_certificates{0};          // certificates a storage role took
    std::uint64_t role_certificates_refused{0};  // refused, or for a slot with no storage role
    // Tunnel keys.
    std::uint64_t tunnel_provisioned{0};          // network roles given their key (and peers)
    std::uint64_t tunnel_provision_failed{0};     // could not be keyed: retried on check
    std::uint64_t tunnel_peer_sets{0};            // TunnelPeers frames from the controller
    std::uint64_t tunnel_peer_sets_forwarded{0};  // accepted by the VTEP's role
    std::uint64_t tunnel_peer_sets_refused{0};    // the role refused it, or its link failed
    std::uint64_t tunnel_peer_sets_held{0};       // stale or duplicate, or no role for the VTEP yet
    std::uint64_t inventory_reports{0};           // sent because VTEPs, keys or health changed
    // Power-on policy (cold-start Requirement 3).
    std::uint64_t power_policies{0};          // verified, newer and kept
    std::uint64_t power_policies_refused{0};  // stale, another server's, unsigned or unstorable
    std::uint64_t images_promoted{0};         // keep_image made a held image the LKG
    std::uint64_t image_promotions_failed{
        0};                                 // keep_image named no held image, or the store failed
    std::uint64_t image_stores{0};          // tables a blk role took
    std::uint64_t image_stores_refused{0};  // a blk role refused one, or its link failed
    std::uint64_t standing_sets{0};         // verified, newer and kept
    std::uint64_t standing_sets_refused{0};
    std::uint64_t standing_frames{0};           // network frames kept for standing NICs
    std::uint64_t standing_frames_refused{0};   // for a standing NIC, but unsigned or unstorable
    std::uint64_t standing_seeded{0};           // stored frames replayed before standing starts
    std::uint64_t instance_secrets{0};          // NICs given their standing instance's secrets
    std::uint64_t instance_secrets_refused{0};  // a secret did not open, or the role refused
    // The storage target on a BlueField-2 card (dpu-profiles task 8).
    std::uint64_t storage_access{0};          // a NIC's ports set on its net role
    std::uint64_t storage_access_refused{0};  // the role refused or did not answer
    std::uint64_t storage_logins{0};          // a guest login put on or removed from a NIC
    std::uint64_t storage_logins_refused{0};  // the role refused or did not answer
    // Host images (cold-start Requirement 2, server-provisioning task 4).
    std::uint64_t boot_images{0};          // assignments verified, newer and kept
    std::uint64_t boot_images_refused{0};  // stale, unsigned, unstorable, or no keeper
    std::uint64_t host_boots{0};           // boot function filled and the host released
    std::uint64_t host_boots_failed{0};    // no image to boot, or the fill failed: host held
    std::uint64_t host_boots_resumed{0};   // a restarted helm took the boot the host runs
    std::uint64_t host_starts{0};          // hull's agent came up after a release
    std::uint64_t host_fallbacks{0};       // rebooted onto another image after a failed start
    std::uint64_t host_start_timeouts{0};  // no agent, and the one fallback was already used
    // Releasing the boot function (server-provisioning Requirement 4.2).
    std::uint64_t boot_releases{0};           // BOOT_RELEASED for the boot helm filled
    std::uint64_t boot_releases_stale{0};     // for another boot epoch, or no released host
    std::uint64_t boot_functions_hidden{0};   // hidden after a release
    std::uint64_t boot_functions_reshown{0};  // shown again after the host reset on its own
    std::uint64_t boot_function_failures{0};  // the control could not show or hide it
    // host_power records (server-provisioning Requirement 3).
    std::uint64_t host_power{0};          // applied
    std::uint64_t host_power_refused{0};  // unsigned, stale, VMs running, or the backplane failed
    // Hardware identity (server-provisioning Requirement 6).
    std::uint64_t identity_reports{0};   // hardware_identity reports sent
    std::uint64_t hardware_changes{0};   // reports that differed from the baseline
    std::uint64_t identity_failures{0};  // a role's identity could not be read (not unsupported)
    // BlueField card checks (bluefield2-control-card task 2).
    std::uint64_t card_host_slots_dropped{0};  // host slots while the card does not serve
    std::uint64_t card_blk_refused{0};         // oar-blk attaches refused for crypto
    std::uint64_t card_power_off_failed{0};
    // kvm (helm-kvm-guests task 11).
    std::uint64_t power_relayed{0};            // hull answered ok
    std::uint64_t power_relay_refused{0};      // hull refused, or nothing to fall back on
    std::uint64_t power_fallbacks{0};          // hull silent: the BMC was used
    std::uint64_t power_fallback_failed{0};    // and refused
    std::uint64_t card_images{0};              // written to the inactive slot, re-armed, or running
    std::uint64_t card_images_refused{0};      // refused by the keeper or the updater
    std::uint64_t card_promotions{0};          // keep_image made the running slot the primary
    std::uint64_t card_promotions_refused{0};  // its trial had ended, or BootOrder failed
    std::uint64_t card_watchdog_failures{0};   // pets the watchdog refused
    std::uint64_t card_placements{0};          // kept for the next card boot
    std::uint64_t card_placements_refused{0};  // stale, unverified, another card's
    std::uint64_t service_layouts{0};          // kept for the next host boot's frame
    std::uint64_t service_layouts_refused{0};  // stale, unverified, or no keeper
    // kvm's helm disk (task 5b).
    std::uint64_t helm_disk_images{0};          // a pair written, re-armed, or already running
    std::uint64_t helm_disk_images_refused{0};  // refused by a keeper or the updater
    // The planned handover (kvm, task 5b): images hull asked for that
    // were streamed or unknown, and HELM_HANDOVER answers.
    std::uint64_t helm_images_streamed{0};
    std::uint64_t helm_images_unknown{0};
    std::uint64_t handovers{0};
    std::uint64_t handovers_refused{0};
    std::uint64_t helm_disk_promotions{0};
    std::uint64_t helm_disk_promotions_refused{0};
    std::uint64_t helm_disk_unread{0};   // hull's entries did not boot the updater
    std::uint64_t card_slots_unread{0};  // boot(): the boot variables did not read     // the BMC
                                         // refused the shutdown after the answer
    std::uint64_t firmware_applies{0};   // host_firmware_apply staged (or already matching)
    std::uint64_t firmware_applies_refused{0};  // unsigned, stale, closed, other model, BMC failed
    // Decommission (server-provisioning Requirement 5).
    std::uint64_t decommissions{0};            // accepted (or resumed)
    std::uint64_t decommissions_refused{0};    // unsigned, stale, or something still on the server
    std::uint64_t decommission_retries{0};     // a step failed and is retried on the next pass
    std::uint64_t drives_sanitized{0};         // drives a storage role sanitized
    std::uint64_t drives_failed{0};            // drives reported failed (to be destroyed)
    std::uint64_t decommission_dropped{0};     // records dropped meanwhile
    std::uint64_t unenrolled_dropped{0};       // records dropped while not enrolled
    std::uint64_t tunnel_rotations{0};         // epochs raised by the controller
    std::uint64_t tunnel_rotations_stale{0};   // at or below the epoch held: ignored
    std::uint64_t tunnel_rotations_failed{0};  // not saved, not derived, or not delivered
    // VTEP credentials.
    std::uint64_t credential_requests{0};             // credential_request reports sent
    std::uint64_t vtep_credentials{0};                // kept: newer than the one held
    std::uint64_t vtep_credentials_stale{0};          // not newer: dropped
    std::uint64_t vtep_credentials_refused{0};        // the VTEP's role refused it
    std::uint64_t credential_revocations{0};          // lists kept: newer for their cell
    std::uint64_t credential_revocations_stale{0};    // not newer: dropped
    std::uint64_t credential_revocations_refused{0};  // a network role refused one
    // Cell keys.
    std::uint64_t cell_key_frames{0};          // kept: a newer certificate or list
    std::uint64_t cell_key_frames_stale{0};    // not newer: dropped
    std::uint64_t cell_key_frames_refused{0};  // a role refused one (not unsupported)
    // OarLink scheduling (fleet-scale-networking task 11): chunks of bulk
    // transfers sent, one per link per pass.
    std::uint64_t bulk_chunks{0};
    std::uint64_t frame_notices{0};          // forwarded to every network role
    std::uint64_t frame_notices_refused{0};  // a network role refused one
    // VPC stream frames (task 5): forwarded to every network role, and
    // refused by one (until task 6 a role answers unsupported).
    std::uint64_t vpc_streams{0};
    std::uint64_t vpc_streams_refused{0};
    // The server's EdgeGroup (task 14): kept (a new group, or a newer
    // version of the one held) and sent to every network and edge role,
    // dropped as no newer, and refused by a role.
    std::uint64_t edge_groups{0};
    std::uint64_t edge_groups_stale{0};
    std::uint64_t edge_groups_refused{0};
    // The helm disk's entries first in the BMC's boot order (helm-kvm-
    // guests task 10d): changed there, already first, and failed (asked
    // again on hull's next answer).
    std::uint64_t boot_orders_set{0};
    std::uint64_t boot_orders_current{0};
    std::uint64_t boot_orders_failed{0};
    // helm_group records (kvm): kept, refused (off, unsigned, not newer),
    // and hull's answers to the relay (ok, or anything else).
    std::uint64_t helm_groups{0};
    std::uint64_t helm_groups_refused{0};
    std::uint64_t helm_groups_applied{0};
    std::uint64_t helm_groups_not_applied{0};
};

class HelmDaemon final : public ControllerSink, public ReportSink, public SequencerObserver {
public:
    using Clock = DaemonConfig::Clock;
    // Opens the sideband to the role on `slot` (called once it is link-ready).
    using SidebandConnector =
        std::function<std::expected<std::unique_ptr<Binding>, BindingError>(SlotNumber)>;
    // Where reports go: ControllerLink::report, which is thread-safe.
    using ReportOut = std::function<void(proto::ReportBody)>;

    // Every reference must outlive the daemon.
    HelmDaemon(DaemonConfig config, KeyStore& keys, AuditLog& audit, HostPort& host,
               Backplane& backplane, SidebandConnector connect, ReportOut reports);

    HelmDaemon(const HelmDaemon&) = delete;
    auto operator=(const HelmDaemon&) -> HelmDaemon& = delete;
    HelmDaemon(HelmDaemon&&) = delete;
    auto operator=(HelmDaemon&&) -> HelmDaemon& = delete;
    ~HelmDaemon() override;

    // ---- loop thread --------------------------------------------------------

    // Powers the slots, attaches every one that comes up, fills the boot
    // function (with a host_booter), releases the host
    // (PowerSequencer::boot) and publishes the first inventory. With
    // nothing to boot the host stays held until a boot_image record gives
    // it an image.
    auto boot() -> BootResult;
    // Boots (as boot()) from the loop once `at` has passed, unless the host
    // is held: helm keeps serving its controller link while it waits out
    // the power-on policy (cold-start Requirement 3.2).
    auto schedule_boot(Clock::time_point at) -> void;
    // A host_power override (Requirement 3.5): `on` boots at the next pass
    // whatever the wait, `hold` keeps the host in reset, `none` returns to
    // the scheduled time. No effect once booted.
    auto set_host_power_override(HostPowerOverride override_) -> void;
    // After helm's power returned (call from on_boot): starts the kept
    // standing set's instances before any envelope is relayed (cold-start
    // Requirement 4.4; CommandRouter::expect_standing). First it hands
    // the standing volumes' frames and keys to the storage roles and key
    // store, and the stored network frames to the network roles, as if
    // the controller had just sent them (Requirement 5.1-5.2), so the
    // standing starts' prepares find them. False, with
    // nothing to wait for, when no set is kept or it pins nothing; `done`
    // is then never called.
    auto expect_standing(StandingRoundDone done) -> bool;
    [[nodiscard]] auto boot_pending() const noexcept -> bool { return _boot_at.has_value(); }
    [[nodiscard]] auto booted() const noexcept -> bool { return _booted; }
    // The image the host was last released onto (loop thread); empty
    // before that, or with no host_booter.
    [[nodiscard]] auto host_boot() const noexcept -> const std::optional<HostBoot>& {
        return _host_boot;
    }
    // Serves queued traffic, router deadlines and sequencer checks until
    // stop is requested.
    auto run(const std::stop_token& stop) -> void;
    // One pass: waits up to `wait` for queued traffic, handles it, polls
    // the router, runs a due check and republishes the inventory.
    auto run_once(std::chrono::milliseconds wait) -> void;
    // The storage target on a BlueField-2 card (dpu-profiles task 8): the
    // ports (oar::StoragePort bits) VM `vm`'s NICs may reach, from the
    // interfaces of its network attachments (iSCSI, NVMe/TCP); 0 closes
    // the target to them. Sent to each of the VM's NICs on its net role
    // now and whenever the NIC is prepared again or its role reconnects.
    // The router calls it (RouterConfig::on_storage_ports) as the VM's
    // NVMe/TCP and iSCSI attachments, which a target function serves
    // (storage-vm-nvme task 17), come and go. Call it on the thread that
    // calls run_once.
    auto set_storage_ports(VmId vm, std::uint8_t ports) -> void;
    [[nodiscard]] auto storage_ports(VmId vm) const -> std::uint8_t;
    // The guest's half of those attachments (storage-vm-nvme task 17,
    // Requirement 14.3): the logins helm drew for each (RouterConfig::
    // on_storage_logins), sent to each of the VM's NICs on its net role
    // (OarLink storage_login), which serves them through the NIC's
    // instance metadata; a login that went is removed there. Sent with
    // the ports, so again when a NIC is prepared or its role reconnects.
    auto set_storage_logins(VmId vm, std::vector<GuestLogin> logins) -> void;
    // Holds the host and powers every slot off.
    auto shutdown() -> void;

    [[nodiscard]] auto router() const noexcept -> const CommandRouter& { return _router; }
    [[nodiscard]] auto pool() const noexcept -> const DevicePool& { return _pool; }
    [[nodiscard]] auto sequencer() const noexcept -> const PowerSequencer& { return _sequencer; }
    [[nodiscard]] auto attached(SlotNumber slot) const -> bool;
    [[nodiscard]] auto stats() const -> DaemonStats;
    [[nodiscard]] auto keyring() const noexcept -> const TunnelKeyring& { return _keyring; }
    // The health a network role last reported (loop thread); empty for
    // other roles, or before the first answer.
    [[nodiscard]] auto role_health(SlotNumber slot) const -> std::optional<oar::Health>;
    // Whether any link still has a bulk transfer queued; run_once does not
    // wait for the inbox while one does.
    [[nodiscard]] auto bulk_pending() const -> bool;
    [[nodiscard]] auto group_usage() const noexcept -> const GroupUsageStats& {
        return _groups.stats();
    }
    [[nodiscard]] auto security_usage() const noexcept -> const SecurityUsageStats& {
        return _security_usage.stats();
    }
    [[nodiscard]] auto nat_usage() const noexcept -> const NatUsageStats& {
        return _nat_usage.stats();
    }
    [[nodiscard]] auto stream_status() const noexcept -> const StreamStatusStats& {
        return _stream_status.stats();
    }
    [[nodiscard]] auto edge_feed() const noexcept -> const EdgeFeed& { return _edges; }
    // Null without DaemonConfig::card_status.
    [[nodiscard]] auto card_status() const noexcept -> const CardStatusReporter* {
        return _card_status ? &*_card_status : nullptr;
    }

    // ---- any thread ---------------------------------------------------------

    auto on_envelope(const proto::Envelope& envelope) -> void override;
    auto on_map_update(const proto::MapUpdate& update, std::span<const std::byte> frame)
        -> void override;
    auto on_replica_config(const proto::ReplicaConfig& config, std::span<const std::byte> frame)
        -> void override;
    auto on_volume_op(const proto::VolumeOp& op, std::span<const std::byte> frame) -> void override;
    auto on_lease_grant(const proto::LeaseGrant& grant) -> void override;
    auto on_role_certificate(const proto::RoleCertificate& certificate) -> void override;
    auto on_volume_key(const proto::VolumeKey& key, std::span<const std::byte> frame)
        -> void override;
    auto on_tunnel_peers(const proto::TunnelPeers& peers, std::span<const std::byte> frame)
        -> void override;
    auto on_image_key(const proto::ImageKey& key, std::span<const std::byte> frame)
        -> void override;
    auto on_vpc_config(const proto::VpcConfigFrame& config, std::span<const std::byte> frame)
        -> void override;
    auto on_group_policy(const proto::GroupPolicy& policy, std::span<const std::byte> frame)
        -> void override;
    auto on_group_members(const proto::GroupMembers& members, std::span<const std::byte> frame)
        -> void override;
    auto on_security_policy(const proto::SecurityPolicy& policy, std::span<const std::byte> frame)
        -> void override;
    auto on_edge_mapping(const proto::EdgeMapping& mapping, std::span<const std::byte> frame)
        -> void override;
    auto on_instance_metadata(const proto::InstanceMetadata& metadata,
                              std::span<const std::byte> frame) -> void override;
    auto on_volume_layout(const proto::VolumeLayout& layout, std::span<const std::byte> frame)
        -> void override;
    auto on_self_test(const proto::SelfTest& request) -> void override;
    auto on_power_policy(const proto::PowerPolicy& policy, std::span<const std::byte> frame)
        -> void override;
    auto on_standing_set(const proto::StandingSet& set, std::span<const std::byte> frame)
        -> void override;
    auto on_boot_image(const proto::BootImage& assignment, std::span<const std::byte> frame)
        -> void override;
    auto on_card_placement(const proto::CardPlacement& placement, std::span<const std::byte> frame)
        -> void override;
    auto on_service_vm_layout(const proto::ServiceVmLayout& layout,
                              std::span<const std::byte> frame) -> void override;
    auto on_host_firmware_apply(const proto::HostFirmwareApply& order,
                                std::span<const std::byte> frame) -> void override;
    auto on_host_power(const proto::HostPower& order, std::span<const std::byte> frame)
        -> void override;
    auto on_helm_group(const proto::HelmGroup& group, std::span<const std::byte> frame)
        -> void override;
    auto on_decommission(const proto::Decommission& order, std::span<const std::byte> frame)
        -> void override;
    // Reads a decommission a power loss interrupted (Requirement 5.5),
    // checking its signature again. Call once, before boot(): when it
    // returns true the daemon resumes it before anything else, and the
    // host is never released.
    auto load_decommission() -> bool;
    [[nodiscard]] auto decommissioning() const noexcept -> bool {
        return _decommission.has_value();
    }
    [[nodiscard]] auto decommissioned() const noexcept -> bool { return _decommissioned; }
    // Enrolled under this server's ID (or no enrollment configured): the
    // host may run and records are taken.
    [[nodiscard]] auto enrolled() const noexcept -> bool;
    auto on_rotate_vtep_key(const proto::RotateVtepKey& request) -> void override;
    auto on_frame_notice(const proto::FrameNotice& notice) -> void override;
    auto on_vpc_stream(const proto::VpcStream& stream, std::span<const std::byte> frame)
        -> void override;
    auto on_edge_group(const proto::EdgeGroup& group, std::span<const std::byte> frame)
        -> void override;
    auto on_vtep_credential(const proto::VtepCredential& credential,
                            std::span<const std::byte> frame) -> void override;
    auto on_cell_key_certificate(const proto::CellKeyCertificate& certificate,
                                 std::span<const std::byte> frame) -> void override;
    auto on_cell_key_revocations(const proto::CellKeyRevocations& list,
                                 std::span<const std::byte> frame) -> void override;
    auto on_credential_revocations(const proto::CredentialRevocations& list,
                                   std::span<const std::byte> frame) -> void override;
    // A slot hull wrote (RSP_SLOT or EVT_SLOT), from the MailboxDevice.
    auto post_host_slot(const mailbox::Slot& slot) -> void;
    // The newest published snapshot (ControllerSession's InventorySource).
    [[nodiscard]] auto inventory() const -> proto::Inventory;
    // Thread-safe: the newest DaemonConfig::boot_cache reading, or nothing
    // when that is empty (ControllerSession's BootCacheSource).
    [[nodiscard]] auto boot_cache() const -> std::optional<proto::BootCache>;

    // ---- callbacks on the loop thread (router and sequencer) ----------------

    auto report(proto::ReportBody body) -> void override;
    auto on_slot_ready(SlotNumber slot) -> void override;
    auto on_slot_recovered(SlotNumber slot) -> void override;
    auto on_role_lost(SlotNumber slot) -> void;
    auto on_slot_faulted(SlotNumber slot) -> void override;

private:
    struct MapFrame {
        std::uint32_t vni{0};
        std::uint64_t map_version{0};
        std::vector<std::byte> frame;
    };
    struct ConfigFrame {
        std::uint64_t volume_id{0};
        std::uint64_t epoch{0};
        std::vector<std::byte> frame;
    };
    struct OpFrame {
        std::vector<std::byte> frame;
    };
    struct KeyFrame {
        std::vector<std::byte> frame;
    };
    struct PeersFrame {
        proto::TunnelPeers peers;
        std::vector<std::byte> frame;
    };
    struct ImageKeyFrame {
        std::vector<std::byte> frame;
    };
    struct VpcFrame {
        std::uint32_t vni{0};
        std::uint64_t config_version{0};
        std::vector<std::byte> frame;
    };
    struct SecurityFrame {
        std::uint32_t vni{0};
        std::uint64_t policy_version{0};
        std::vector<std::byte> frame;
    };
    struct EdgeFrame {
        proto::EdgeMapping mapping;  // without its entries: the feed needs the header
        std::vector<std::byte> frame;
    };
    struct PolicyFrame {
        proto::GroupPolicy policy;
        std::vector<std::byte> frame;
    };
    struct MembersFrame {
        proto::GroupMembers members;
        std::vector<std::byte> frame;
    };
    struct MetadataFrame {
        std::uint64_t nic_id{0};
        std::uint64_t metadata_version{0};
        std::vector<std::byte> frame;
    };
    struct CredentialFrame {
        proto::VtepCredential credential;
        std::vector<std::byte> frame;
    };
    struct RevocationsFrame {
        std::uint32_t cell_id{0};
        std::uint64_t list_version{0};
        std::vector<std::byte> frame;
    };
    struct CellKeyFrame {
        bool revocations{false};      // a CellKeyRevocations, else a certificate
        proto::KeyId cell_key_id{0};  // certificates
        std::uint64_t order{0};       // serial, or list_version
        std::vector<std::byte> frame;
    };
    struct StreamFrame {
        std::uint32_t vni{0};
        std::vector<std::byte> frame;
    };
    struct EdgeGroupFrame {
        std::uint32_t group_id{0};
        std::uint64_t group_version{0};
        bool peer{false};  // another group of the cell, for edge roles (task 15)
        std::vector<std::byte> frame;
    };
    struct LayoutFrame {
        std::uint64_t volume_id{0};
        std::uint64_t epoch{0};
        bool member{false};    // this server is a member or gateway: for khold roles
        bool attached{false};  // an attachment names this server: for blk roles
        std::vector<std::byte> frame;
    };
    struct PowerPolicyFrame {
        proto::PowerPolicy policy;
        std::vector<std::byte> frame;
    };
    struct StandingSetFrame {
        std::vector<std::byte> frame;
    };
    struct BootImageFrame {
        proto::BootImage assignment;
        std::vector<std::byte> frame;
    };
    struct HostPowerFrame {
        proto::HostPower order;
        std::vector<std::byte> frame;
    };
    struct DecommissionFrame {
        proto::Decommission order;
        std::vector<std::byte> frame;
    };
    struct FirmwareApplyFrame {
        proto::HostFirmwareApply order;
        std::vector<std::byte> frame;
    };
    struct CardPlacementFrame {
        proto::CardPlacement placement;
        std::vector<std::byte> frame;
    };
    struct ServiceLayoutFrame {
        proto::ServiceVmLayout layout;
        std::vector<std::byte> frame;
    };
    struct HelmGroupFrame {
        proto::HelmGroup group;
        std::vector<std::byte> frame;
    };
    // How one slot's media sanitize stands.
    enum class SanitizeStep : std::uint8_t {
        pending,
        running,
        done
    };
    struct DecommissionRun {
        DecommissionPhase phase{DecommissionPhase::keys};
        std::vector<std::byte> frame;
        std::map<SlotNumber, SanitizeStep> slots;
        std::optional<Clock::time_point> media_deadline;
        Clock::time_point next_media{};
    };
    using Item = std::variant<
        proto::Envelope, MapFrame, mailbox::Slot, ConfigFrame, OpFrame, proto::LeaseGrant, KeyFrame,
        proto::RoleCertificate, PeersFrame, ImageKeyFrame, VpcFrame, PolicyFrame, MembersFrame,
        MetadataFrame, LayoutFrame, proto::SelfTest, PowerPolicyFrame, StandingSetFrame,
        BootImageFrame, HostPowerFrame, DecommissionFrame, proto::RotateVtepKey, CredentialFrame,
        RevocationsFrame, SecurityFrame, CellKeyFrame, EdgeFrame, proto::FrameNotice, StreamFrame,
        EdgeGroupFrame, FirmwareApplyFrame, CardPlacementFrame, ServiceLayoutFrame, HelmGroupFrame>;
    // Where a NIC with a kept record is plugged: its network role's slot
    // and function.
    struct MetadataHome {
        SlotNumber slot{0};
        oar::FunctionNumber fn{0};
    };

    struct SlotState;

    // The router's OarPort for a slot: forwards to the slot's current link,
    // which is replaced when the role restarts and absent while it is down.
    class SlotPort final : public OarPort {
    public:
        SlotPort(SlotState& slot, HelmDaemon& daemon) noexcept : _slot{&slot}, _daemon{&daemon} {}

        auto prepare_function(const oar::PrepareFunction& request)
            -> std::expected<void, LinkError> override;
        auto clean_function(const oar::CleanFunction& request)
            -> std::expected<void, LinkError> override;
        auto deliver_key(oar::FunctionNumber fn, VolumeId volume, ScopedKey key,
                         std::optional<ScopedKey> image_key)
            -> std::expected<void, LinkError> override;
        auto drop_key(const oar::DropKey& request) -> std::expected<void, LinkError> override;
        auto create_volume(const oar::CreateVolume& request)
            -> std::expected<void, LinkError> override;
        auto delete_volume(const oar::DeleteVolume& request)
            -> std::expected<void, LinkError> override;
        auto rewrap_volume(const oar::RewrapVolume& request)
            -> std::expected<void, LinkError> override;
        auto replica_config(std::span<const std::byte> frame)
            -> std::expected<void, LinkError> override;
        auto group_policy(std::span<const std::byte> frame)
            -> std::expected<void, LinkError> override;
        auto group_usage() -> std::expected<std::vector<oar::UsageEntry>, LinkError> override;
        auto security_usage()
            -> std::expected<std::vector<oar::SecurityUsageEntry>, LinkError> override;
        auto edge_mapping(std::span<const std::byte> frame)
            -> std::expected<void, LinkError> override;
        auto edge_status() -> std::expected<oar::EdgeStatus, LinkError> override;
        auto edge_usage() -> std::expected<std::vector<proto::EdgeUsageEntry>, LinkError> override;
        auto nat_usage() -> std::expected<proto::NatUsage, LinkError> override;
        auto stream_status() -> std::expected<proto::StreamStatus, LinkError> override;
        auto group_members(std::span<const std::byte> frame)
            -> std::expected<void, LinkError> override;
        auto group_membership(std::optional<std::uint32_t> since)
            -> std::expected<std::optional<OarLink::Memberships>, LinkError> override;
        auto target_access(const oar::TargetAccess& access)
            -> std::expected<void, LinkError> override;
        auto eject(const oar::Eject& request) -> std::expected<oar::EjectState, LinkError> override;
        auto copy_volume(const oar::CopyVolume& request, std::optional<ScopedKey> local_key,
                         std::optional<ScopedKey> network_key)
            -> std::expected<oar::CopyAnswer, LinkError> override;

    private:
        SlotState* _slot;
        HelmDaemon* _daemon;
    };

    struct SlotState {
        SlotNumber number{0};
        LinkConfig config;
        std::unique_ptr<Binding> binding;
        std::unique_ptr<OarLink> link;  // set while attached
        std::optional<oar::Inventory> inventory;
        bool pending{false};  // link-ready, attach failed: retried on check
        // hull replaced the role (on_role_lost): replay attachments once
        // the new one answers.
        bool replay{false};
        bool card_refused{false};  // oar-blk refused for the card's crypto: reported once
        // The role has answered (or refused) role_identity at least once.
        bool identity_read{false};
        // The certificate request last reported for this slot, and when.
        std::vector<std::byte> reported_csr;
        Clock::time_point reported_at{};
        // A network role not yet given its tunnel key: retried on check.
        bool keys_pending{false};
        std::optional<oar::Health> health;  // network roles: the last answer
        // The public key last asked to be certified for this slot, and when.
        proto::TunnelPublicKey credential_asked{};
        // The key whose credential the role last accepted (task 4: the
        // inventory's certified flag).
        std::optional<proto::TunnelPublicKey> credential_held;
        Clock::time_point credential_asked_at{};
        SlotPort port;

        SlotState(SlotNumber n, LinkConfig c, HelmDaemon& daemon)
            : number{n}, config{c}, port{*this, daemon} {}
    };

    [[nodiscard]] auto now() const -> Clock::time_point;
    auto enqueue(Item item) -> void;
    auto handle(Item& item) -> void;
    auto apply_map(MapFrame& map) -> void;
    // One chunk of each link's oldest bulk transfer.
    auto pump_bulk() -> void;
    // VPC configs: kept per VNI, to every attached net role (with or
    // without a VTEP).
    [[nodiscard]] static auto is_net_role(const SlotState& slot) -> bool;
    [[nodiscard]] static auto is_edge_role(const SlotState& slot) -> bool;
    auto forward_vpc_config(VpcFrame& config) -> void;
    auto replay_vpc_configs(SlotState& slot) -> void;
    auto count_vpc_refusal(const std::expected<void, LinkError>& r) -> void;
    // Security policies likewise: the newest per VNI, to every net role,
    // and again to a net role whose sideband reopens before any NIC is
    // prepared there (vpc-security-groups Requirement 5.4).
    auto forward_security_policy(SecurityFrame& policy) -> void;
    auto replay_security_policies(SlotState& slot) -> void;
    auto count_security_refusal(const std::expected<void, LinkError>& r) -> void;
    // Instance metadata: kept per NIC, sent to the NIC's net role before
    // the prepare that plugs it, dropped when its detach completes.
    auto keep_metadata(MetadataFrame& metadata) -> void;
    auto plug_metadata(SlotState& slot, oar::FunctionNumber fn, std::uint64_t nic_id) -> void;
    auto unplug_metadata(SlotNumber slot, oar::FunctionNumber fn) -> void;
    // The storage target: the VM's NICs on net roles, each sent the VM's
    // ports when they change, after its prepare and after its role
    // reconnects.
    auto storage_nic_prepared(SlotState& slot, const oar::PrepareFunction& request) -> void;
    auto storage_nic_cleaned(SlotNumber slot, oar::FunctionNumber fn) -> void;
    auto update_storage_access(VmId vm) -> void;
    auto replay_storage_access(SlotState& slot) -> void;
    // A blk role's image stores (storage-vm-nvme task 6d), whole, each
    // time its sideband comes up.
    auto send_image_stores(SlotState& slot) -> void;
    auto replay_metadata(SlotState& slot) -> void;
    auto count_metadata_refusal(const std::expected<void, LinkError>& r) -> void;
    // Block volumes: to every attached hold role.
    [[nodiscard]] static auto is_hold(const SlotState& slot) -> bool;
    [[nodiscard]] static auto is_blk(const SlotState& slot) -> bool;
    auto count_blk_refusal(const std::expected<void, LinkError>& r) -> void;
    auto forward_config(ConfigFrame& config) -> void;
    auto forward_op(const OpFrame& op) -> void;
    auto forward_grant(const proto::LeaseGrant& grant) -> void;
    auto replay_configs(SlotState& slot) -> void;
    auto take_hold_reports() -> void;
    // khold: layouts to khold and blk roles, self-tests to khold roles.
    [[nodiscard]] static auto is_khold(const SlotState& slot) -> bool;
    auto forward_layout(LayoutFrame& layout) -> void;
    auto replay_layouts(SlotState& slot) -> void;
    auto count_layout_refusal(const std::expected<void, LinkError>& r) -> void;
    auto forward_self_test(const proto::SelfTest& request) -> void;
    auto boot_if_due() -> void;
    // Fills the boot function (skipping `failed`), reporting the attempt
    // to on_host_boot. True if the host may be released.
    auto fill_boot_function(const std::optional<proto::ImageDigest>& failed) -> bool;
    // Starts watching for hull's agent after a release.
    auto watch_host_start() -> void;
    // The agent came up, or its time ran out: the fallback (once).
    auto check_host_start() -> void;
    // Shows the boot function before a release (Requirement 4.2).
    auto show_boot_function() -> void;
    // Acts on a new BOOT_RELEASED, and shows a hidden function again after
    // a host reset.
    auto check_boot_release() -> void;
    // Asks a slot's role for its board identity (server-provisioning 6.1).
    auto read_identity(SlotState& slot) -> void;
    // Sends a hardware_identity report when the identity changed.
    auto report_identity() -> void;
    // A host_power record: verified, sequenced, applied, reported.
    // host_power on a BlueField card (Requirement 3.3), after the
    // signature, sequence and VM checks: the status to answer.
    auto card_host_power(const proto::HostPower& order) -> proto::CommandStatus;
    // host_power off on a card, already answered: before_host_off, then
    // the BMC.
    auto card_power_off(bool force) -> void;
    // host_power on kvm (Requirement 9.1-9.4), after the signature,
    // sequence and VM checks; the outcome of a relay comes later, in
    // on_power_relayed.
    auto relay_host_power(const proto::HostPower& order, std::span<const std::byte> frame)
        -> proto::CommandStatus;
    auto on_power_relayed(const proto::HostPower& order, helm::mailbox::Status status) -> void;
    // kvm's helm disk (task 5b).
    auto read_disk_boot() -> void;
    auto keep_boot_order() -> void;
    auto on_disk_boot(mailbox::Status status,
                      const std::optional<mailbox::HelmDiskBootState>& state, bool read) -> void;
    auto apply_helm_disk() -> void;
    auto on_handover_asked(const mailbox::HandoverAsked& ask) -> void;
    // A host_firmware_apply record: verified, sequenced, staged, reported.
    auto apply_host_firmware(const proto::HostFirmwareApply& order,
                             std::span<const std::byte> frame) -> proto::CommandStatus;
    auto apply_helm_group(const proto::HelmGroup& group, std::span<const std::byte> frame) -> bool;
    auto relay_helm_group() -> void;
    auto load_helm_group() -> void;
    auto apply_host_power(const proto::HostPower& order, std::span<const std::byte> frame)
        -> proto::CommandStatus;
    // host_power on: boots, or releases a held host onto a filled boot
    // function.
    auto power_host_on() -> proto::CommandStatus;
    // A decommission record: verified, sequenced, refused while anything
    // is still on the server, else kept and begun.
    auto apply_decommission(const proto::Decommission& order, std::span<const std::byte> frame)
        -> proto::CommandStatus;
    // Something a decommission must wait for (Requirement 5.1): a VM, a
    // network volume attachment, or a storage replica of this server.
    [[nodiscard]] auto server_in_use() const -> bool;
    // Holds the host for good: a decommissioning server boots nothing.
    auto hold_host_for_decommission() -> void;
    auto save_decommission() -> void;
    // One pass of the decommission in progress.
    auto step_decommission() -> void;
    // The media step for one slot; true once the slot is done.
    auto sanitize_slot(SlotState& slot, SanitizeStep& step, bool overdue) -> bool;
    // Reports every drive helm knows on `slot` as failed (a role that
    // cannot sanitize, or did not answer in time).
    auto report_failed_drives(SlotNumber slot) -> void;
    auto finish_decommission() -> void;
    // Applies an enrollment event, counting a failure; true if applied.
    auto enrollment_event(EnrollmentEvent event) -> bool;
    [[nodiscard]] static auto enrolls(const SlotState& slot) -> bool;
    auto poll_identity(SlotState& slot) -> void;
    auto deliver_certificate(const proto::RoleCertificate& certificate) -> void;
    auto count_refusal(const std::expected<void, LinkError>& r) -> void;
    // Tunnel keys and network health.
    [[nodiscard]] static auto is_net(const SlotState& slot) -> bool;
    auto provision_tunnel(SlotState& slot) -> void;
    auto forward_peers(const PeersFrame& peers) -> void;
    // Offers a network frame to the standing frames keeper.
    auto keep_standing_frame(proto::RecordType type, std::span<const std::byte> frame) -> void;
    // The standing volumes and stored network frames (expect_standing).
    auto seed_standing(const proto::StandingSet& set) -> void;
    // A standing instance's secrets to the network role of one of its NICs
    // (cold-start Requirement 5.4), opened in the secure element for the
    // send and wiped after it. Nothing for a NIC no pinned instance names.
    auto send_secrets(SlotState& slot, std::uint64_t nic_id) -> void;
    auto rotate_tunnel_key(const proto::RotateVtepKey& request) -> void;
    // VTEP credentials: requests, and the kept frames forwarded and replayed.
    [[nodiscard]] auto now_unix() const -> std::uint64_t;
    auto poll_credential(SlotState& slot) -> void;
    auto keep_credential(CredentialFrame& credential) -> void;
    auto keep_revocations(RevocationsFrame& list) -> void;
    // Frame notices go to every network role at once, as control traffic.
    auto forward_notice(const proto::FrameNotice& notice) -> void;
    auto forward_stream(StreamFrame& stream) -> void;
    // The server's edge group: kept when it is another group or a newer
    // version, sent to every network and edge role now and to each one
    // provisioned later.
    auto keep_edge_group(EdgeGroupFrame& group) -> void;
    auto send_edge_group(SlotState& slot) -> void;
    auto send_edge_group_frame(SlotState& slot, const std::vector<std::byte>& frame) -> void;
    auto send_credentials(SlotState& slot) -> void;
    auto keep_cell_key(CellKeyFrame& frame) -> void;
    auto send_cell_keys(SlotState& slot) -> void;
    // Every kept frame: the list, then each certificate.
    [[nodiscard]] auto cell_key_frames() const -> std::vector<std::vector<std::byte>>;
    auto count_cell_key_refusal(const std::expected<void, LinkError>& r) -> void;
    auto poll_health(SlotState& slot) -> void;
    // Opens the sideband, reads the inventory, registers with the router.
    auto attach(SlotState& slot) -> bool;
    auto detach(SlotState& slot) noexcept -> void;
    auto on_sideband_dropped(SlotState& slot) -> void;
    auto check() -> void;
    auto publish() -> void;
    auto slot_state(SlotNumber slot) -> SlotState*;

    DaemonConfig _config;
    KeyStore* _keys;
    SidebandConnector _connect;
    ReportOut _reports;
    DevicePool _pool;
    CommandRouter _router;
    PowerSequencer _sequencer;
    std::optional<Clock::time_point> _boot_at;
    // The host start being watched (Requirement 2.4): the agent restarts
    // counted at release, and when the agent must have come up by.
    std::optional<HostBoot> _host_boot;
    std::optional<Clock::time_point> _start_deadline;
    std::uint64_t _restarts_at_release{0};
    // The boot function's state (Requirement 4.2): BOOT_RELEASED events
    // handled, the host resets last seen, and whether it is hidden.
    std::uint64_t _boot_releases_seen{0};
    std::optional<std::uint64_t> _host_resets_seen;
    bool _boot_hidden{false};
    bool _fallback_used{false};
    // resume_host_boot: tried once, on the first fill; taken.
    bool _resume_tried{false};
    bool _resumed{false};
    HostPowerOverride _host_override{HostPowerOverride::none};
    bool _booted{false};
    std::optional<DecommissionRun> _decommission;
    bool _decommissioned{false};
    bool _mismatch_reported{false};
    bool _card_reported{false};
    bool _disk_read_pending{false};
    std::optional<Clock::time_point> _disk_read_at;
    std::optional<std::uint8_t> _boot_order_primary;  // put first in the BMC's order
    // The kept helm_group frame (kvm), and hull's agent restarts when it
    // was last relayed.
    std::vector<std::byte> _helm_group;
    std::uint64_t _helm_group_version{0};
    std::uint64_t _helm_group_restarts{0};
    // The card lets helm serve the host (or there is no card).
    [[nodiscard]] auto card_serves() const noexcept -> bool {
        return _config.card_gate == nullptr || _config.card_gate->serve();
    }
    std::map<SlotNumber, std::unique_ptr<SlotState>> _slots;
    Clock::time_point _next_check;
    Clock::time_point _next_reports;
    Clock::time_point _next_identity;
    std::map<std::uint64_t, ConfigFrame> _volume_configs;  // the newest, by volume
    std::map<std::uint64_t, LayoutFrame> _layouts;         // the newest khold layout, by volume
    TunnelKeyring _keyring;
    std::map<std::uint32_t, VpcFrame> _vpc_configs;             // the newest, by VNI
    std::map<std::uint32_t, SecurityFrame> _security_policies;  // the newest, by VNI
    std::map<oar::Vtep, CredentialFrame> _credentials;          // the newest, by VTEP
    std::map<std::uint32_t, RevocationsFrame> _revocations;     // the newest, by cell
    std::map<proto::KeyId, CellKeyFrame> _cell_certificates;    // the newest, by cell_key_id
    std::optional<CellKeyFrame> _cell_revocations;              // the newest list
    std::map<std::uint32_t, EdgeGroupFrame> _peer_edge_groups;  // by group, newest, at most 256
    std::optional<EdgeGroupFrame> _edge_group;                  // the server's, newest
    std::map<std::uint64_t, MetadataFrame> _metadata;           // the newest, by NIC ID
    std::map<std::uint64_t, MetadataHome> _metadata_homes;      // by NIC ID
    // The storage target: each VM's ports (oar::StoragePort bits), and
    // its NICs on net roles with the ports each was last sent.
    struct StorageNic {
        VmId vm{0};
        std::uint8_t sent{0};
        // The logins the role holds for the NIC, by volume: the
        // credentials kept, so a new attachment of the same volume is a
        // different object and is sent again.
        std::map<VolumeId, std::shared_ptr<const TargetCredentials>> logins{};
    };
    std::map<VmId, std::uint8_t> _storage_ports;
    std::map<VmId, std::vector<GuestLogin>> _storage_logins;
    // Brings the logins `nic` holds on its role in line with its VM's.
    auto update_storage_logins(SlotState& slot, oar::FunctionNumber fn, StorageNic& nic) -> void;
    std::map<std::pair<SlotNumber, oar::FunctionNumber>, StorageNic> _storage_nics;
    GroupUsageReporter _groups;
    SecurityUsageReporter _security_usage;
    NatUsageReporter _nat_usage;
    StreamStatusReporter _stream_status;
    EdgeFeed _edges;
    std::optional<CardStatusReporter> _card_status;

    mutable std::mutex _inbox_mutex;
    std::condition_variable _inbox_ready;
    std::vector<Item> _inbox;
    DaemonStats _stats;  // guarded by _inbox_mutex

    mutable std::mutex _snapshot_mutex;
    proto::Inventory _snapshot;
    std::optional<proto::BootCache> _boot_cache;
};

}  // namespace ak::helm
