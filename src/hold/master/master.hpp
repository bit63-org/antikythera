// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The controller's volume state machine, specified by code
// (.kiro/specs/block-volume-service/ design "Controller reference model",
// task 4). The kythira EC2 module links it; the simulation and harbor's
// test controller drive it. It owns every network volume's
// replica set (Requirement 6.1) and decides, and only it decides:
//
//   placement     replicas on distinct servers, and distinct racks and
//                 power domains where the inventory names them; a
//                 placement that cannot honour that is refused (5.1-5.2).
//   epochs        every change of members, roles, attachments, size, QoS
//                 or flags commits epoch + 1 and publishes one
//                 ReplicaConfig per recipient server, members first, then
//                 the attachments' servers (6.2).
//   keys          each attach sends the volume key to the attaching
//                 server alone, per attachment and generation, and
//                 key_allowed() answers no once it detaches (4.4).
//   generations   each attach takes a new generation; detach retires it,
//                 and generation_fenced() says when the primary has
//                 applied the epoch without it (6.4, 6.9).
//   leases        a replica_status from the primary at the current epoch
//                 is its lease request and is acknowledged through the
//                 transport; no other replica is promoted until
//                 lease_ms x (1 + margin) after the last acknowledgement,
//                 or the old primary confirmed its demotion (6.3).
//   failures      a secondary the primary reports, or one whose server
//                 falls silent, leaves the in-sync set at a new epoch
//                 (6.5); a primary reported by its initiator and
//                 confirmed (by a member's report, its own fault, or its
//                 server's silence) stops getting lease acknowledgements
//                 and is replaced by the in-sync secondary with the
//                 highest reported sequence once its lease has run out
//                 (6.6); with no in-sync replica left the volume is
//                 io_suspended and impaired until enable_io() (6.8).
//   elasticity    resize() grows a volume (never shrinks it) and set_qos()
//                 changes its limits, each at a new epoch; set_class()
//                 changes its class: the class's limits at once, and its
//                 replica count through the rules below, a rebuild for
//                 each replica added and an immediate removal for each
//                 one dropped (10.3-10.4).
//   rebuild       a volume short of its replication factor gets a joining
//                 replica: the same server when a replica it lost comes
//                 back (or still reachable, after rejoin_after) within the
//                 resync window (partial resync), another server otherwise; fewest in-sync replicas
//                 first, then class priority, with global and per-server limits so a server loss is
//                 rebuilt many-to-many (7.1-7.5).
//   moves         target joins, becomes a secondary, then the source
//                 leaves; a primary hands over (leaving, drain,
//                 demotion_confirmed or lease expiry, then the target is
//                 primary) and the replica count never drops (8.1-8.5);
//                 drain() moves everything off a server (8.4).
//   snapshots     a cut over one or more volumes (prepare to every
//                 primary, commit to every member once all have
//                 prepared, abort on a refusal or timeout), then an
//                 upload by a secondary; deleting snapshots schedules
//                 one mark-and-sweep per lineage at a time, during which
//                 that lineage's uploads wait (11.1-11.3, 11.8).
//   scrubs        every in-sync replica (primary or secondary) is sent a
//                 scrub VolumeOp scrub_interval after it was first seen
//                 and after each scrub that finished (ok, or io_error:
//                 the bad blocks it could not mend are a fault of their
//                 own), at most scrubs_per_server at once per server, so
//                 each replica is read in full well within 14 days
//                 (5.5); a refused or abandoned scrub is tried again
//                 after scrub_retry.
//   erasure       when a lineage has no volume and no snapshot left its
//                 key is destroyed, once, and the lineage is never reused
//                 (12.4).
//
// Single-threaded and deterministic: time is passed in (any monotonic
// origin), and the only outputs are Transport calls. VolumeOps are resent
// on tick() until their outcome arrives (roles run an op_id at most once),
// and a member that has not applied the current epoch is sent its config
// again. Frames leave unsigned with no key_id: the transport signs them.
//
// Not modelled here: clones and hydration progress (later tasks).

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <span>
#include <vector>

#include "proto/replica_config.hpp"
#include "proto/report.hpp"
#include "proto/volume_op.hpp"

namespace ak::hold::master {

using Time = std::chrono::milliseconds;  // controller monotonic clock

// One attachment's claim to the lineage key (Requirement 4.4): the
// transport has kythira KMS wrap it to `server`'s helm transport key and
// sends the VolumeKey on that server's controller link.
struct KeyGrant {
    std::uint64_t server_id{0};
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t attachment_id{0};
    std::uint32_t generation{0};
    friend auto operator==(const KeyGrant&, const KeyGrant&) -> bool = default;
};

// What the master sends. One ReplicaConfig per recipient (server_id
// inside); VolumeOps likewise.
class Transport {
public:
    Transport() = default;
    Transport(const Transport&) = delete;
    auto operator=(const Transport&) -> Transport& = delete;
    Transport(Transport&&) = delete;
    auto operator=(Transport&&) -> Transport& = delete;
    virtual ~Transport() = default;

    virtual auto send_config(const proto::ReplicaConfig& config) -> void = 0;
    virtual auto send_op(const proto::VolumeOp& op) -> void = 0;
    // Acknowledges the lease request of `server`, primary of `volume` at
    // `epoch`; the primary's lease runs lease_ms from when it asked.
    virtual auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void = 0;
    // Mark and sweep: delete every chunk object of `lineage` not named by
    // one of `live` manifests; call Master::gc_finished when done.
    virtual auto sweep_lineage(std::uint64_t lineage, std::span<const proto::ManifestName> live)
        -> void = 0;
    // The lineage's last volume and snapshot are gone: destroy its KMS key.
    virtual auto destroy_lineage_key(std::uint64_t lineage) -> void = 0;
    // Deliver the volume key for one new attachment, to its own server
    // only; called before the config that names the attachment goes out,
    // so the key waits at helm rather than the route waiting for it.
    virtual auto send_volume_key(const KeyGrant& grant) -> void = 0;
};

struct Timing {
    Time server_silence{10'000};  // a hold role silent this long is down
    std::uint32_t lease_ms{4000};
    std::uint32_t lease_margin_pct{10};  // clock-rate error allowance
    std::uint32_t resync_window_s{900};
    Time suspicion_ttl{10'000};  // an unconfirmed primary_timeout expires
    // A replica out of the set whose server still reports rejoins (partial
    // resync) after this, so a flapping link does not churn epochs.
    Time rejoin_after{30'000};
    Time retry{1000};  // VolumeOp and config resend interval
    std::uint32_t prepare_timeout_ms{1000};
    // Scrubs (Requirement 5.5: every replica within 14 days).
    Time scrub_interval{std::chrono::days{7}};
    Time scrub_retry{std::chrono::minutes{10}};
    std::uint32_t scrub_mib_per_s{50};
};

struct Limits {
    std::size_t rebuilds{16};            // joining replicas at once, all volumes
    std::size_t rebuilds_per_server{2};  // joining replicas per target server
    std::size_t drain_moves{4};          // moves started by drain() at once
    std::size_t scrubs_per_server{1};    // scrub ops outstanding per server
};

// Controller policy carried as numbers (design "QoS and elasticity").
struct VolumeClass {
    std::uint8_t replicas{2};  // 2 to 5
    proto::VolumeQos qos{};
    bool multi_attach_allowed{false};
    std::uint8_t priority{0};  // rebuild order among equals: higher first
    friend auto operator==(const VolumeClass&, const VolumeClass&) -> bool = default;
};

[[nodiscard]] auto general_class() noexcept -> VolumeClass;      // gp3-like
[[nodiscard]] auto provisioned_class() noexcept -> VolumeClass;  // io2-like

struct StorageServer {
    std::uint64_t server_id{0};
    proto::StorageEndpoint endpoint{};
    std::uint16_t port{0};
    std::uint32_t rack{0};   // 0: not reported
    std::uint32_t power{0};  // 0: not reported
    std::uint64_t capacity_bytes{0};
    friend auto operator==(const StorageServer&, const StorageServer&) -> bool = default;
};

struct VolumeSpec {
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    std::uint64_t capacity_blocks{0};
    std::uint32_t block_size{proto::block_size_4096};
    VolumeClass volume_class{general_class()};
    bool multi_attach{false};
    proto::VolumeSource source{};
    friend auto operator==(const VolumeSpec&, const VolumeSpec&) -> bool = default;
};

enum class Error : std::uint8_t {
    bad_spec,
    duplicate_server,
    unknown_server,
    duplicate_volume,
    unknown_volume,
    erased_lineage,    // its key was destroyed; IDs are never reused
    no_placement,      // not enough servers in distinct failure domains
    attachment_limit,  // 16 already
    duplicate_attachment,
    unknown_attachment,
    multi_attach_needed,  // a second read-write attachment without multi_attach
    attached,             // delete with attachments left
    suspended,            // no primary to serve or copy from
    busy,                 // a move or snapshot is already running on it
    not_member,
    shrink,  // volumes only grow
    not_suspended,
    no_candidate,  // enable_io: no surviving replica reachable
    unknown_snapshot,
    duplicate_snapshot,
    not_empty,  // restore() into a master that already holds state
};

[[nodiscard]] auto to_string(Error e) noexcept -> const char*;

struct Member {
    std::uint64_t server_id{0};
    proto::ReplicaRole role{proto::ReplicaRole::secondary};
    std::uint32_t replica_gen{0};
    std::uint64_t applied_epoch{0};  // from replica_status
    std::uint64_t last_seq{0};
    bool replacement{false};  // a rebuild target a returning replica may displace
    friend auto operator==(const Member&, const Member&) -> bool = default;
};

// A replica out of the in-sync set, kept for partial resync.
struct AwayReplica {
    std::uint64_t server_id{0};
    std::uint32_t replica_gen{0};
    std::uint64_t last_seq{0};
    Time since{0};
    friend auto operator==(const AwayReplica&, const AwayReplica&) -> bool = default;
};

// A replica's next scrub.
struct ScrubPlan {
    Time due{0};
    std::uint64_t op_id{0};  // the scrub running, if any
    friend auto operator==(const ScrubPlan&, const ScrubPlan&) -> bool = default;
};

struct Move {
    std::uint64_t from{0};
    std::uint64_t to{0};
    bool handing_over{false};  // the source is primary and now leaving
    bool demotion_confirmed{false};
    friend auto operator==(const Move&, const Move&) -> bool = default;
};

struct Volume {
    VolumeSpec spec;
    std::uint64_t epoch{0};
    std::uint32_t flags{0};
    proto::VolumeQos qos{};
    std::vector<Member> members;  // ascending server_id
    std::vector<AwayReplica> away;
    std::vector<proto::VolumeAttachment> attachments;  // ascending attachment_id
    std::map<std::uint32_t, std::uint64_t> retired;    // generation -> epoch without it
    std::uint32_t next_generation{1};
    std::uint32_t next_replica_gen{1};
    std::optional<Time> lease_acked;
    std::set<std::uint64_t> primary_suspects;  // reporters of primary_timeout
    std::optional<Time> suspected_at;
    bool failover{false};  // confirmed: no more lease, replace when it runs out
    std::optional<Move> move;
    bool loss_possible{false};  // enable_io resumed from a replica not known in sync
    std::optional<proto::ManifestName> last_manifest;
    Time published{0};
    // By (server, replica_gen), for the in-sync members.
    std::map<std::pair<std::uint64_t, std::uint32_t>, ScrubPlan> scrubs;
    friend auto operator==(const Volume&, const Volume&) -> bool = default;
};

enum class SnapshotStatus : std::uint8_t {
    preparing,
    uploading,
    completed,
    failed,
};

struct SnapshotPart {
    std::uint64_t volume_id{0};
    std::uint64_t lineage_id{0};
    bool prepared{false};
    std::uint64_t cut_seq{0};
    std::uint64_t uploader{0};
    bool upload_sent{false};
    std::optional<proto::ManifestName> manifest;
    friend auto operator==(const SnapshotPart&, const SnapshotPart&) -> bool = default;
};

struct Snapshot {
    std::uint64_t snapshot_id{0};  // also the cut_id
    std::uint32_t store_id{0};
    SnapshotStatus status{SnapshotStatus::preparing};
    Time started{0};
    std::vector<SnapshotPart> parts;
    friend auto operator==(const Snapshot&, const Snapshot&) -> bool = default;
};

// ---- committed state (kythira EC2 task 9) ------------------------------
//
// A replicated controller runs the master on one leader and commits its
// decisions before they take effect (kythira .kiro/specs/ec2-compatible-api/
// design "The volume master runs on the volume group's leader"). The
// committed part is what export_state() returns: every field a decision
// writes. What only the current leader needs is left out and rebuilt by
// restore(): replica reports (applied epochs, sequence numbers), lease
// acknowledgement times, unconfirmed primary suspicions, server silence
// clocks and resend times. A caller compares two exports to learn whether
// a call decided anything; if it did, it commits the export (or the
// records that changed) before releasing what the call sent.

struct ServerRecord {
    StorageServer info;
    bool up{true};
    bool draining{false};
    friend auto operator==(const ServerRecord&, const ServerRecord&) -> bool = default;
};

struct LineageRecord {
    std::uint64_t lineage_id{0};
    bool gc_wanted{false};
    bool gc_running{false};
    friend auto operator==(const LineageRecord&, const LineageRecord&) -> bool = default;
};

struct MasterState {
    // The exporting master's clock when it exported. Every Time below is on
    // that clock; restore() moves them onto its own.
    Time taken{0};
    std::vector<ServerRecord> servers;  // ascending server_id
    // Without the leader-only fields: members' applied_epoch and last_seq
    // are 0, lease_acked and suspected_at empty, primary_suspects empty,
    // published 0.
    std::vector<Volume> volumes;          // ascending volume_id
    std::vector<Snapshot> snapshots;      // ascending snapshot_id
    std::vector<LineageRecord> lineages;  // ascending lineage_id
    std::vector<std::uint64_t> erased;    // ascending
    std::vector<proto::VolumeOp> ops;     // ascending op_id, unsigned
    std::uint64_t next_op{1};
    friend auto operator==(const MasterState&, const MasterState&) -> bool = default;
};

class Master {
public:
    Master(Transport& transport, Timing timing = {}, Limits limits = {}) noexcept
        : _transport{&transport}, _timing{timing}, _limits{limits} {}

    // ---- inventory -----------------------------------------------------
    [[nodiscard]] auto add_server(const StorageServer& server, Time now)
        -> std::expected<void, Error>;
    // Starts moving every replica off `server`; drained() when done.
    [[nodiscard]] auto drain(std::uint64_t server) -> std::expected<void, Error>;
    [[nodiscard]] auto drained(std::uint64_t server) const -> bool;
    [[nodiscard]] auto server_up(std::uint64_t server) const -> bool;

    // ---- volumes -------------------------------------------------------
    [[nodiscard]] auto create_volume(const VolumeSpec& spec, Time now)
        -> std::expected<void, Error>;
    [[nodiscard]] auto delete_volume(std::uint64_t volume, Time now) -> std::expected<void, Error>;
    // A new attachment; returns its generation.
    [[nodiscard]] auto attach(std::uint64_t volume, std::uint64_t attachment_id,
                              std::uint64_t server, proto::AttachMode mode, Time now)
        -> std::expected<std::uint32_t, Error>;
    // ---- mirror migrations (kythira khold task 19) ----------------------
    //
    // A volume moving between hold and khold (kythira .kiro/specs/
    // khold-block-service/ design "Mirror migration between backends")
    // has one hold end, driven by the host through these calls:
    //   hold target  create_volume() with source kind mirror (every block
    //                awaits the copier), adopt_attachments() with the
    //                source's attachments for the mirror phase, then
    //                end_mirror() at cut-over, or detach() and
    //                delete_migrated() at a stop;
    //   hold source  nothing during the copy; detach() of each attachment
    //                at cut-over, then delete_migrated();
    //   either end   attach_copier() for the copier's session (reads on a
    //                source, hydrate writes on a target), detach() after.
    //
    // The volume's attachments, verbatim (IDs, servers, generations and
    // modes): a mirror target takes its source's, so the initiator's one
    // attachment and generation open both ends. No key is granted: each
    // server already holds the lineage key for the attachment. bad_spec
    // unless the volume's source kind is mirror (or for a malformed list);
    // an attachment the list drops retires its generation as detach() does.
    [[nodiscard]] auto adopt_attachments(std::uint64_t volume,
                                         std::span<const proto::VolumeAttachment> attachments,
                                         Time now) -> std::expected<void, Error>;
    // The end of a migration that no longer serves goes, as
    // delete_volume() deletes it, except that its lineage lives on in the
    // other backend: the lineage key is not destroyed and the lineage
    // stays open, so a later migration back can create a volume in it.
    // delete_volume() would see the lineage's last hold volume go and
    // destroy the key the other end still encrypts with.
    [[nodiscard]] auto delete_migrated(std::uint64_t volume, Time now)
        -> std::expected<void, Error>;
    // The cut-over: the volume stops being a mirror target (its source
    // becomes none at a new epoch) and its replicas forget what they still
    // awaited. bad_spec unless the source kind is mirror.
    [[nodiscard]] auto end_mirror(std::uint64_t volume, Time now) -> std::expected<void, Error>;
    // A read-only attachment for the migration's copier on `server`, with
    // no key grant (the copier moves ciphertext); returns its generation.
    [[nodiscard]] auto attach_copier(std::uint64_t volume, std::uint64_t attachment_id,
                                     std::uint64_t server, Time now)
        -> std::expected<std::uint32_t, Error>;
    // Retires the attachment's generation (detach, forced detach, replace).
    [[nodiscard]] auto detach(std::uint64_t volume, std::uint64_t attachment_id, Time now)
        -> std::expected<void, Error>;
    // True once the primary has applied an epoch without `generation`:
    // a forced detach may unplug, another server may attach (6.9).
    [[nodiscard]] auto generation_fenced(std::uint64_t volume, std::uint32_t generation) const
        -> bool;
    // Whether `server` may hold `volume`'s key for `attachment_id` at
    // `generation`: the volume lists that attachment, on that server, at
    // that generation (Requirement 4.4). A transport resending a key, or
    // helm asking for one again after a restart, checks this first.
    [[nodiscard]] auto key_allowed(std::uint64_t server, std::uint64_t volume,
                                   std::uint64_t attachment_id, std::uint32_t generation) const
        -> bool;
    [[nodiscard]] auto resize(std::uint64_t volume, std::uint64_t capacity_blocks, Time now)
        -> std::expected<void, Error>;
    [[nodiscard]] auto set_qos(std::uint64_t volume, const proto::VolumeQos& qos, Time now)
        -> std::expected<void, Error>;
    // Moves the volume to class `cls` while it stays attached
    // (Requirement 10.4): its QoS becomes the class's at a new epoch. With
    // more replicas, tick() adds them as rebuilds (Requirement 7); with
    // fewer, the surplus leaves in that same epoch and its replicas are
    // deleted: joining ones first, then secondaries on a draining server,
    // on a server that is down, on the fullest server. The primary and a
    // move's source and target never leave this way. Refused: a class
    // without multi-attach for a multi-attach volume (multi_attach_needed),
    // and fewer replicas while a move runs (busy) or with I/O suspended or
    // a failover pending (suspended).
    [[nodiscard]] auto set_class(std::uint64_t volume, const VolumeClass& cls, Time now)
        -> std::expected<void, Error>;
    // Resumes an io_suspended volume from its best surviving replica,
    // accepting the loss of recent writes (Requirement 6.8).
    [[nodiscard]] auto enable_io(std::uint64_t volume, Time now) -> std::expected<void, Error>;
    // Moves the replica on `from` to `to` (0: the master picks).
    [[nodiscard]] auto move_replica(std::uint64_t volume, std::uint64_t from, std::uint64_t to,
                                    Time now) -> std::expected<void, Error>;

    // ---- snapshots -----------------------------------------------------
    // A crash-consistent cut of `volumes` (one or more), uploaded to
    // `store_id`.
    [[nodiscard]] auto create_snapshot(std::uint64_t snapshot_id,
                                       std::span<const std::uint64_t> volumes,
                                       std::uint32_t store_id, Time now)
        -> std::expected<void, Error>;
    [[nodiscard]] auto delete_snapshot(std::uint64_t snapshot_id, Time now)
        -> std::expected<void, Error>;
    // The transport's sweep of `lineage` finished.
    auto gc_finished(std::uint64_t lineage, Time now) -> void;

    // ---- inputs --------------------------------------------------------
    auto on_report(const proto::Report& report, Time now) -> void;
    auto tick(Time now) -> void;

    // ---- replication ---------------------------------------------------
    // The committed state, taken at `now` (see MasterState).
    [[nodiscard]] auto export_state(Time now) const -> MasterState;
    // Rebuilds an empty master from `state` at `now`, as a new leader does.
    // Every primary is treated as holding a lease acknowledged at `now`, so
    // no other replica is promoted before lease_ms x (1 + margin) from now
    // (kythira Requirement 9.5); every server's silence counts from `now`;
    // ops and configs not yet applied go out again on tick(). Refused:
    // not_empty when this master holds anything, bad_spec when `state` is
    // inconsistent (unsorted or duplicate records, a member, attachment or
    // op naming an unknown server or volume).
    [[nodiscard]] auto restore(const MasterState& state, Time now) -> std::expected<void, Error>;
    // A planned disconnection (a fleet node draining, kythira Requirement
    // 16.2): `server` is about to go silent and should reconnect by
    // `deadline`, so its silence counts from then, not from its last
    // report. Never moves the clock back; unknown servers are ignored.
    auto reconnecting(std::uint64_t server, Time deadline) -> void;

    // ---- queries -------------------------------------------------------
    [[nodiscard]] auto volume(std::uint64_t id) const -> const Volume*;
    [[nodiscard]] auto snapshot(std::uint64_t id) const -> const Snapshot*;
    // The config `server` gets for `volume` at its current epoch.
    [[nodiscard]] auto config_for(const Volume& v, std::uint64_t server) const
        -> proto::ReplicaConfig;
    [[nodiscard]] auto pending_ops() const -> std::size_t { return _ops.size(); }
    [[nodiscard]] auto lineage_erased(std::uint64_t lineage) const -> bool {
        return _erased.contains(lineage);
    }

private:
    struct Server {
        StorageServer info;
        Time last_seen{0};
        bool up{true};
        bool draining{false};
    };
    struct PendingOp {
        proto::VolumeOp op;
        Time sent{0};
    };
    struct Lineage {
        bool gc_wanted{false};
        bool gc_running{false};
    };

    [[nodiscard]] auto find(std::uint64_t volume) -> Volume*;
    [[nodiscard]] auto live(std::uint64_t volume) -> std::expected<Volume*, Error>;
    [[nodiscard]] auto used_bytes(std::uint64_t server) const -> std::uint64_t;
    [[nodiscard]] auto joining_on(std::uint64_t server) const -> std::size_t;
    [[nodiscard]] auto joining_total() const -> std::size_t;
    // `count` servers with room for `bytes`, distinct from each other and
    // from `keep` in every reported failure domain, never one of
    // `exclude`; only `only` when it is not 0.
    [[nodiscard]] auto place(std::uint64_t bytes, std::size_t count,
                             const std::vector<std::uint64_t>& keep,
                             const std::vector<std::uint64_t>& exclude,
                             std::uint64_t only = 0) const
        -> std::optional<std::vector<std::uint64_t>>;

    auto commit(Volume& v, Time now, const std::vector<std::uint64_t>& also = {}) -> void;
    [[nodiscard]] auto add_attachment(std::uint64_t volume, std::uint64_t attachment_id,
                                      std::uint64_t server, proto::AttachMode mode, bool grant,
                                      Time now) -> std::expected<std::uint32_t, Error>;
    auto publish(const Volume& v, std::uint64_t server) -> void;
    // Returns the op_id.
    auto send_op(const Volume& v, std::uint64_t server, proto::VolumeOpArgs args, Time now)
        -> std::uint64_t;
    auto delete_replica(const Volume& v, std::uint64_t server, std::uint32_t replica_gen, Time now)
        -> void;

    [[nodiscard]] auto lease_expired(const Volume& v, Time now) const -> bool;
    // Takes the member on `server` out of the in-sync set (to `away`).
    auto drop_member(Volume& v, std::uint64_t server, Time now) -> void;
    auto confirm_failover(Volume& v, Time now) -> void;
    auto fail_over(Volume& v, Time now) -> void;
    auto promote_joined(Volume& v, Member& m, Time now) -> void;
    auto finish_handover(Volume& v, Time now) -> void;
    auto start_move(Volume& v, std::uint64_t from, std::uint64_t to, Time now)
        -> std::expected<void, Error>;
    auto server_returned(std::uint64_t server, Time now) -> void;
    auto server_lost(std::uint64_t server, Time now) -> void;
    auto schedule_rebuilds(Time now) -> void;
    auto schedule_drains(Time now) -> void;
    auto schedule_scrubs(Time now) -> void;
    // Fails uploads of `volume` whose uploader on `server` left the set.
    auto uploader_lost(std::uint64_t volume, std::uint64_t server) -> void;

    auto on_status(std::uint64_t server, const proto::ReplicaStatusEntry& e, Time now) -> void;
    auto on_fault(std::uint64_t server, const proto::VolumeFault& f, Time now) -> void;
    auto on_demotion(std::uint64_t server, const proto::DemotionConfirmed& d, Time now) -> void;
    auto on_outcome(std::uint64_t server, const proto::OpOutcome& o, Time now) -> void;
    auto on_progress(std::uint64_t server, const proto::SnapshotProgress& p, Time now) -> void;

    auto abort_snapshot(Snapshot& s, Time now) -> void;
    auto commit_snapshot(Snapshot& s, Time now) -> void;
    auto send_uploads(Time now) -> void;
    auto maybe_erase(std::uint64_t lineage) -> void;
    // delete_volume() and delete_migrated(): `erase` lets the lineage's
    // key go with its last volume.
    [[nodiscard]] auto remove_volume(std::uint64_t volume, bool erase, Time now)
        -> std::expected<void, Error>;
    auto run_gc() -> void;
    // The newest completed manifest of `volume` among remaining snapshots.
    [[nodiscard]] auto newest_manifest(std::uint64_t volume) const
        -> std::optional<proto::ManifestName>;

    Transport* _transport;
    Timing _timing;
    Limits _limits;
    std::map<std::uint64_t, Server> _servers;
    std::map<std::uint64_t, Volume> _volumes;
    std::map<std::uint64_t, Snapshot> _snapshots;
    std::map<std::uint64_t, Lineage> _lineages;
    std::set<std::uint64_t> _erased;
    std::map<std::uint64_t, PendingOp> _ops;  // by op_id
    std::uint64_t _next_op{1};
};

}  // namespace ak::hold::master
