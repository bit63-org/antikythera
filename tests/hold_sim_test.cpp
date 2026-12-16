// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/block-volume-service/ tasks 9 to 11: the deterministic
// simulation (Requirement 15.1). The real master, three real hold servers
// over crash-model files and the real initiator run on one simulated
// clock, joined by a simulated network: each session is a pair of FIFO
// pipes with random latency, and configs, reports and lease grants travel
// between the master and the holds with their own delay. A seeded
// schedule crashes holds, the primary among them (power loss, then
// restart from what survived), and cuts sessions while a guest workload
// of overlapping reads and writes runs; the controller drops members that
// stop acknowledging, replaces a primary that stops answering, and brings
// dropped members back as joining replicas that the primary resyncs or
// rebuilds. Afterwards every operation must have completed, every read
// must be linearizable per block, all three replicas must be back in
// sync, and every in-sync replica must hold the same data; throughout, at
// most one hold may hold a lease.
//
// Crashes come while every hold is up and at least two replicas are in
// sync, so one is always left to serve; a joining member may crash, and
// the primary while one is joining. Initiators' faults reach the controller by another path (not
// modelled): the members' reports confirm a lost primary.
//
// Elasticity (task 19): a run may also grow the volume mid-workload, after
// which the guest writes across the old end too, and move it to a
// two-replica class and back, so a replica leaves and is rebuilt while
// I/O goes on.
//
// Movement and multi-attach (tasks 17-18): a scenario may run more
// storage servers than replicas and, mid-workload, move the primary
// (a planned handover) or a secondary to another server, or drain servers
// until the controller reports them empty and their replicas deleted.
// Throughout, the controller's set keeps at least three replicas in sync
// (the new one joins before the old leaves) and no guest operation fails
// or waits as long as a second. It may also attach several guests on
// different compute servers, read-write and read-only, whose operations
// must together be linearizable per block; a read-only guest's writes
// fail, and one guest may be cut off from its controller and detached,
// after which its writes fail without disturbing the others.
//
// AK_SIM_SEED=<n> reruns one seed; AK_SIM_SEEDS=<n> sets how many seeds
// the run covers. ctest runs a short sweep; `ctest -C Nightly -L nightly`
// runs the long one.

#define BOOST_TEST_MODULE hold_sim_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "hold/master/master.hpp"
#include "hold/server/server.hpp"
#include "hold/store/file_layer.hpp"
#include "oar/blk/initiator.hpp"
#include "proto/hold_wire.hpp"
#include "proto/replica_config.hpp"
#include "proto/report.hpp"

namespace {

namespace proto = ak::proto;
namespace m = ak::hold::master;
namespace blk = ak::oar::blk;
namespace utf = boost::unit_test;
using namespace std::chrono_literals;
using Clock = ak::hold::Clock;
using Bytes = std::vector<std::byte>;
using ak::hold::SessionId;

// Each case runs on the simulated clock, so its wall time is CPU time: a
// guard against a hang, not a deadline. Under the sanitizers on a 4-CPU
// GitHub-hosted runner shared with other ctest entries, a movement case
// took over the unit-test 30 s (PR #192, 2026-12-01).
constexpr unsigned sim_case_timeout_seconds = 120;

constexpr std::uint64_t compute = 100;  // the first guest's server; guests' are this and above
constexpr std::uint64_t vol = 7;
constexpr std::uint64_t att = 70;
constexpr std::uint32_t bs = 4096;
constexpr std::uint64_t blocks = 32;  // the range the workload touches
constexpr std::uint64_t capacity = 256;
constexpr std::uint64_t grown_capacity = 512;
// After a grow the workload also touches this window across the old end.
constexpr std::uint64_t window = capacity - (blocks / 2);
constexpr std::uint16_t port = 7300;
constexpr std::size_t max_outstanding = 4;

const Clock::time_point t0{std::chrono::seconds{1000}};

auto endpoint(std::uint64_t id) -> proto::StorageEndpoint {
    proto::StorageEndpoint e{};
    e[0] = std::byte{0xFD};
    e[15] = static_cast<std::byte>(id);
    return e;
}

auto env_number(const char* name) -> std::optional<std::uint64_t> {
    const char* v = std::getenv(name);  // NOLINT(concurrency-mt-unsafe): read before any thread
    if (v == nullptr || *v == '\0') {
        return std::nullopt;
    }
    return std::strtoull(v, nullptr, 10);
}

struct Params {
    Clock::duration workload{20s};  // faults and guest I/O stop after this
    Clock::duration settle{90s};    // then everything must finish within this
    Clock::duration max_latency{2ms};
    bool faults{true};
    // Also crash the primary at this point of the workload, down long
    // enough that the controller replaces it.
    std::optional<Clock::duration> crash_primary;
    // Grow the volume to grown_capacity at this point of the workload.
    std::optional<Clock::duration> grow_at;
    // Move to a two-replica class here, and back to three 3 s later.
    std::optional<Clock::duration> reclass_at;
    // Corrupt a written block on one replica this often (latent errors),
    // with replicas scrubbed every scrub_interval.
    std::optional<Clock::duration> corrupt_every;
    // Change controller leaders this often (kythira EC2 task 9): the
    // master's committed state is exported, the old master stops, and after
    // an election gap in which reports go nowhere and nothing ticks, a new
    // master restored from that state takes over.
    std::optional<Clock::duration> leader_change_every;
};

constexpr std::chrono::milliseconds election_gap{700};

constexpr std::chrono::seconds scrub_interval{2};

// A guest: one attachment of the volume, on its own compute server.
struct GuestSpec {
    std::uint64_t server{compute};
    std::uint64_t attachment{att};
    proto::AttachMode mode{proto::AttachMode::rw};
};

// Something the operator does at a point of the workload (tasks 17-18).
enum class ActionKind : std::uint8_t {
    move_primary,    // move the primary's replica to a server the master picks
    move_secondary,  // likewise a secondary's
    drain_primary,   // drain the primary's server
    drain_secondary,
    detach_guest,  // cut the guest off from the controller, then detach it
};

struct Action {
    Clock::duration at{};
    ActionKind kind{ActionKind::move_primary};
    std::size_t guest{0};  // detach_guest
};

// What tasks 17-18 add on top of Params.
struct Scenario {
    std::uint64_t holds{3};
    bool multi_attach{false};
    std::vector<GuestSpec> guests{GuestSpec{}};
    std::vector<Action> actions;
};

// One guest operation and what it saw.
struct Op {
    std::size_t guest{0};
    bool expect_failure{false};  // a read-only guest's write, a detached guest's I/O
    bool write{false};
    std::uint64_t lba{0};
    std::uint64_t n{0};
    Bytes buf;
    Clock::time_point invoked{};
    std::optional<Clock::time_point> completed;
    std::optional<blk::BackendResult> result;
};

// Block contents name the write that produced them: its op ID and the
// block's LBA, then filler derived from both.
auto stamp(std::span<std::byte> block, std::uint64_t op, std::uint64_t lba) -> void {
    std::uint64_t x = (op * 1'000'003) ^ (lba << 20U) ^ 0x9E37'79B9'7F4A'7C15ULL;
    for (std::size_t i = 0; i + sizeof x <= block.size(); i += sizeof x) {
        x ^= x << 13U;  // xorshift64
        x ^= x >> 7U;
        x ^= x << 17U;
        std::memcpy(block.data() + i, &x, sizeof x);
    }
    std::memcpy(block.data(), &op, sizeof op);
    std::memcpy(block.data() + sizeof op, &lba, sizeof lba);
}

// The write a block came from: 0 for a block never written, nullopt for
// contents no write produced.
auto writer_of(std::span<const std::byte> block, std::uint64_t lba)
    -> std::optional<std::uint64_t> {
    if (std::ranges::all_of(block, [](std::byte b) { return b == std::byte{0}; })) {
        return 0;
    }
    std::uint64_t op = 0;
    std::memcpy(&op, block.data(), sizeof op);
    Bytes expect(block.size());
    stamp(expect, op, lba);
    if (!std::ranges::equal(block, expect)) {
        return std::nullopt;
    }
    return op;
}

class World;

class HoldSink final : public ak::hold::SessionSink {
public:
    HoldSink(World& w, std::uint64_t id, std::uint32_t incarnation)
        : _w{&w}, _id{id}, _incarnation{incarnation} {}
    auto send(SessionId session, Bytes frame) -> void override;
    auto dial(SessionId session, std::uint64_t server_id, const proto::StorageEndpoint& endpoint,
              std::uint16_t port) -> void override;
    auto hang_up(SessionId session) -> void override;

private:
    World* _w;
    std::uint64_t _id;
    std::uint32_t _incarnation;
};

struct Hold {
    std::uint64_t id{0};
    ak::hold::store::MemFiles files;
    std::unique_ptr<HoldSink> sink;
    std::unique_ptr<ak::hold::HoldServer> server;
    std::optional<proto::ReplicaConfig> config;  // the newest delivered (helm keeps it)
    bool up{true};
    std::uint32_t incarnation{0};  // restarts: sessions of an earlier one are gone
    // What the replica's intent ring held when it reopened after a crash:
    // the extents whose checksums the crash may have left behind.
    std::vector<ak::hold::store::Intent> reopened;
};

class World final : public m::Transport {
    std::mt19937_64 _rng;
    Params _p;
    Scenario _sc;

public:
    World(std::uint64_t seed, Params p, Scenario sc = {})
        : _rng{seed}, _p{p}, _sc{std::move(sc)}, master{*this, timing(p)} {
        for (std::uint64_t id = 1; id <= _sc.holds; ++id) {
            auto& h = _holds[id];
            h.id = id;
            start(h);
            BOOST_TEST_REQUIRE(master
                                   .add_server({.server_id = id,
                                                .endpoint = endpoint(id),
                                                .port = port,
                                                .rack = static_cast<std::uint32_t>(id),
                                                .power = 0,
                                                .capacity_bytes = 1ULL << 30U},
                                               mnow())
                                   .has_value());
        }
        auto cls = m::provisioned_class();  // three replicas
        cls.qos = sim_qos();
        BOOST_TEST_REQUIRE(master
                               .create_volume({.volume_id = vol,
                                               .lineage_id = vol,
                                               .capacity_blocks = capacity,
                                               .block_size = bs,
                                               .volume_class = cls,
                                               .multi_attach = _sc.multi_attach,
                                               .source = {}},
                                              mnow())
                               .has_value());
        for (const auto& g : _sc.guests) {
            auto& guest = _guests.emplace_back(std::make_unique<Guest>(g));
            const auto gen = master.attach(vol, g.attachment, g.server, g.mode, mnow());
            BOOST_TEST_REQUIRE(gen.has_value());
            guest->generation = *gen;
        }
        _pending = _sc.actions;
    }
    World(const World&) = delete;
    auto operator=(const World&) -> World& = delete;
    World(World&&) = delete;
    auto operator=(World&&) -> World& = delete;
    ~World() override = default;

    // ---- m::Transport ---------------------------------------------------
    auto send_config(const proto::ReplicaConfig& c) -> void override {
        schedule(latency(), Deliver{.server = c.server_id, .config = c});
    }
    auto send_op(const proto::VolumeOp& op) -> void override {
        schedule(latency(), DeliverOp{.op = op});
    }
    auto grant_lease(std::uint64_t server, std::uint64_t volume, std::uint64_t epoch)
        -> void override {
        schedule(latency(), Grant{.server = server, .volume = volume, .epoch = epoch});
    }
    auto sweep_lineage(std::uint64_t, std::span<const proto::ManifestName>) -> void override {}
    auto destroy_lineage_key(std::uint64_t) -> void override {}
    auto send_volume_key(const m::KeyGrant& g) -> void override {
        // Requirement 4.4: to the attaching guest's own server only.
        BOOST_TEST(g.volume_id == vol);
        BOOST_TEST(std::ranges::any_of(_sc.guests, [&](const GuestSpec& s) {
            return s.server == g.server_id && s.attachment == g.attachment_id;
        }));
        _keys.push_back(g);
    }

    // ---- the network, from the holds' sinks ------------------------------
    struct End {
        std::uint64_t node{0};  // a hold's server ID, or a guest's (`compute` and up)
        std::uint32_t incarnation{0};
        SessionId session{0};
        friend auto operator<=>(const End&, const End&) = default;
    };

    auto send(End from, Bytes frame) -> void {
        const auto it = _peer.find(from);
        if (it == _peer.end()) {
            return;  // the session is gone
        }
        auto& last = _pipe_last[from];
        last = std::max(last, now + latency());  // TCP: in order
        schedule_at(last, Frame{.to = it->second, .bytes = std::move(frame)});
    }
    auto dial(End from, std::uint64_t to) -> void {
        schedule(latency(), Dial{.from = from, .to = to});
    }
    auto hang_up(End e) -> void {
        if (const auto it = _peer.find(e); it != _peer.end()) {
            const auto other = it->second;
            unlink(e);
            schedule(latency(), Closed{.end = other});
        }
        schedule(0ns, Closed{.end = e});
    }

    // ---- the run ----------------------------------------------------------
    auto run() -> void {
        const auto stop = t0 + _p.workload;
        auto next_tick = t0;
        auto next_fault = t0 + 500ms;
        bool crashed = false;
        bool grown = false;
        int reclass = 0;
        auto next_op = t0;
        auto next_corrupt = t0 + _p.corrupt_every.value_or(0s);
        auto next_leader = t0 + _p.leader_change_every.value_or(0s);
        while (now < stop + _p.settle) {
            const bool working = now < stop;
            if (working && _p.leader_change_every && now >= next_leader) {
                change_leader();
                next_leader = now + *_p.leader_change_every;
            }
            if (now >= next_tick && now >= _leaderless_until) {
                master.tick(mnow());
                next_tick = now + 100ms;
            }
            if (working && _p.crash_primary && !crashed && now >= t0 + *_p.crash_primary) {
                crash(_holds.at(primary()), 15s);
                crashed = true;
            }
            if (working && _p.grow_at && !grown && now >= t0 + *_p.grow_at) {
                BOOST_TEST_REQUIRE(master.resize(vol, grown_capacity, mnow()).has_value());
                grown = true;
            }
            if (working && _p.reclass_at && reclass < 2 &&
                now >= t0 + *_p.reclass_at + (reclass == 0 ? 0s : 3s)) {
                auto cls = reclass == 0 ? m::general_class() : m::provisioned_class();
                cls.qos = sim_qos();
                if (master.set_class(vol, cls, mnow())) {
                    ++reclass;
                }
            }
            if (working) {
                act();
            }
            if (working && _p.corrupt_every && now >= next_corrupt) {
                corrupt();
                next_corrupt = now + *_p.corrupt_every;
            }
            if (working && _p.faults && now >= next_fault) {
                fault();
                next_fault = now + std::chrono::milliseconds{200 + _rng() % 2000};
            }
            if (working && now >= next_op && !_guests.empty()) {
                const auto g = _rng() % _guests.size();
                if (_guests[g]->active && _guests[g]->outstanding < max_outstanding) {
                    submit(g);
                }
                next_op = now + std::chrono::microseconds{_rng() % 3000};
            }
            if (!working) {
                heal();
                // Every replica scrubbed since the last corruption.
                const bool scrubbed = !_p.corrupt_every || now >= stop + 3 * scrub_interval;
                if (outstanding() == 0 && quiet() && scrubbed) {
                    break;
                }
            }
            settle();
            // The next moment anything wants to happen.
            // A tick waits out an election gap; without the max the loop
            // would step 1 us at a time through it.
            auto wake = std::max(next_tick, _leaderless_until);
            if (working) {
                if (!_guests.empty()) {
                    wake = std::min(wake, next_op);  // with no guest it never moves on
                }
                if (_p.faults) {
                    wake = std::min(wake, next_fault);
                }
                if (_p.crash_primary && !crashed) {
                    wake = std::min(wake, t0 + *_p.crash_primary);
                }
                if (_p.grow_at && !grown) {
                    wake = std::min(wake, t0 + *_p.grow_at);
                }
                if (_p.corrupt_every) {
                    wake = std::min(wake, next_corrupt);
                }
                for (const auto& a : _pending) {
                    wake = std::min(wake, t0 + a.at);
                }
            }
            if (!_events.empty()) {
                wake = std::min(wake, _events.begin()->first.first);
            }
            for (const auto& g : _guests) {
                if (const auto w = g->core.next_wake(now)) {
                    wake = std::min(wake, *w);
                }
            }
            for (auto& [id, h] : _holds) {
                if (h.up) {
                    if (const auto w = h.server->next_wake(now)) {
                        wake = std::min(wake, *w);
                    }
                }
            }
            for (const auto& [id, at] : _restart) {
                wake = std::min(wake, at);
            }
            now = std::max(now + 1us, wake);
        }
    }

    // ---- checks -----------------------------------------------------------
    auto check() -> void {
        for (const auto& [id, op] : _ops) {
            BOOST_TEST_INFO("op " << id << (op.write ? " write" : " read") << " lba " << op.lba
                                  << " guest " << op.guest);
            BOOST_TEST_REQUIRE(op.result.has_value());  // nothing left hanging
            // and nothing failed, but what had to
            BOOST_TEST(op.result->has_value() == !op.expect_failure);
        }
        check_reads();
        check_replicas();
    }

    [[nodiscard]] auto ops() const -> std::size_t { return _ops.size(); }
    [[nodiscard]] auto core(std::size_t guest = 0) -> blk::InitiatorCore& {
        return _guests.at(guest)->core;
    }
    // Operations that succeeded, by guest; and how many were expected to fail.
    [[nodiscard]] auto succeeded(std::size_t guest, bool writes) const -> std::size_t {
        return static_cast<std::size_t>(std::ranges::count_if(_ops, [&](const auto& kv) {
            const auto& o = kv.second;
            return o.guest == guest && o.write == writes && o.result && o.result->has_value();
        }));
    }
    [[nodiscard]] auto expected_failures() const -> std::size_t {
        return static_cast<std::size_t>(
            std::ranges::count_if(_ops, [](const auto& kv) { return kv.second.expect_failure; }));
    }
    // The longest any guest operation that succeeded took.
    [[nodiscard]] auto longest_op() const -> Clock::duration {
        Clock::duration out{};
        for (const auto& [id, op] : _ops) {
            if (op.result && op.result->has_value()) {
                out = std::max(out, *op.completed - op.invoked);
            }
        }
        return out;
    }
    // The fewest in-sync replicas (primary, secondary, or a primary
    // handing over) the controller's set had at any instant.
    [[nodiscard]] auto min_in_sync() const -> std::size_t { return _min_in_sync; }
    [[nodiscard]] auto keys() const -> const std::vector<m::KeyGrant>& { return _keys; }
    [[nodiscard]] auto members() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        for (const auto& mem : master.volume(vol)->members) {
            out.push_back(mem.server_id);
        }
        return out;
    }
    [[nodiscard]] auto first_primary() const -> std::uint64_t { return _first_primary; }
    // The servers drained, and whether a hold still keeps any replica dir.
    [[nodiscard]] auto drained_servers() const -> const std::vector<std::uint64_t>& {
        return _drains;
    }
    [[nodiscard]] auto holds_replica(std::uint64_t server) const -> bool {
        const auto& h = _holds.at(server);
        for (std::uint32_t gen = 1; gen < 16; ++gen) {
            if (h.server && h.server->replica_on_disk(vol, gen)) {
                return true;
            }
        }
        return false;
    }  // Guest operations that touched blocks at or past `lba`.
    [[nodiscard]] auto ops_past(std::uint64_t lba) const -> std::size_t {
        return static_cast<std::size_t>(std::ranges::count_if(
            _ops, [&](const auto& kv) { return kv.second.lba + kv.second.n > lba; }));
    }
    [[nodiscard]] auto crashes() const -> std::size_t { return _crashes; }
    [[nodiscard]] auto primary_crashes() const -> std::size_t { return _primary_crashes; }
    [[nodiscard]] auto primary_now() const -> std::uint64_t { return primary(); }
    [[nodiscard]] auto epoch() const -> std::uint64_t { return master.volume(vol)->epoch; }
    [[nodiscard]] auto cuts() const -> std::size_t { return _cuts; }
    [[nodiscard]] auto corrupted() const -> std::size_t { return _corrupted.size(); }
    // Bad blocks the replicas' scrubs found, and blocks rewritten from a
    // good copy (by scrubs and reads alike).
    [[nodiscard]] auto scrub_found() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [id, h] : _holds) {
            n += h.server ? h.server->stats().checksum : 0;
        }
        return n;
    }
    [[nodiscard]] auto repaired() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [id, h] : _holds) {
            n += h.server ? h.server->stats().repaired : 0;
        }
        return n;
    }
    [[nodiscard]] auto copied() const -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [id, h] : _holds) {
            n += h.server ? h.server->stats().copied : 0;
        }
        return n;
    }

    [[nodiscard]] auto leader_changes() const -> std::uint64_t { return _leader_changes; }

    m::Master master;
    Clock::time_point now{t0};

private:
    struct Guest {
        explicit Guest(const GuestSpec& s) : spec{s}, core{{.attachment_id = s.attachment}} {}
        GuestSpec spec;
        blk::InitiatorCore core;
        std::optional<End> end;  // its session, if any
        std::size_t outstanding{0};
        std::uint32_t generation{0};
        bool active{true};        // submits new operations
        bool partitioned{false};  // configs from the controller no longer reach it
    };
    struct Frame {
        End to;
        Bytes bytes;
    };
    struct Dial {
        End from;
        std::uint64_t to{0};
    };
    struct Closed {
        End end;
    };
    struct Deliver {
        std::uint64_t server{0};
        proto::ReplicaConfig config;
    };
    struct Up {  // a report on its way through helm to the master
        std::uint64_t server{0};
        proto::ReportBody body;
    };
    struct Grant {  // a lease acknowledgement on its way down
        std::uint64_t server{0};
        std::uint64_t volume{0};
        std::uint64_t epoch{0};
    };
    struct DeliverOp {
        proto::VolumeOp op;
    };
    using Event = std::variant<Frame, Dial, Closed, Deliver, Up, Grant, DeliverOp>;

    static auto sim_qos() -> proto::VolumeQos {
        return {
            .iops = 1'000'000, .mib_per_s = 100'000, .burst_iops = 1'000'000, .burst_mib = 100'000};
    }

    // Dropped members come back within the run.
    // A new controller leader: what the old one committed is all it has
    // (its lease acknowledgements, report state and silence clocks die with
    // it), and it may not promote another replica until lease_ms x 1.1
    // after it took over. Restoring at the start of the election gap
    // rather than its end is the less conservative choice: the old leader
    // granted nothing after now.
    auto change_leader() -> void {
        const auto state = master.export_state(mnow());
        master = m::Master{*this, timing(_p)};
        BOOST_TEST_REQUIRE(master.restore(state, mnow()).has_value());
        BOOST_TEST((master.export_state(mnow()) == state));
        _leaderless_until = now + election_gap;
        ++_leader_changes;
    }

    static auto timing(const Params& p) -> m::Timing {
        m::Timing t;
        t.rejoin_after = m::Time{3000};
        if (p.corrupt_every) {
            t.scrub_interval = scrub_interval;
        }
        return t;
    }

    [[nodiscard]] auto mnow() const -> m::Time {
        return std::chrono::duration_cast<m::Time>(now.time_since_epoch());
    }
    auto latency() -> Clock::duration {
        return std::chrono::microseconds{
            50 +
            (_rng() %
             static_cast<std::uint64_t>(
                 std::chrono::duration_cast<std::chrono::microseconds>(_p.max_latency).count()))};
    }
    auto schedule(Clock::duration after, Event e) -> void {
        schedule_at(now + after, std::move(e));
    }
    auto schedule_at(Clock::time_point at, Event e) -> void {
        _events.emplace(std::pair{at, _seq++}, std::move(e));
    }

    auto start(Hold& h) -> void {
        ++h.incarnation;
        h.sink = std::make_unique<HoldSink>(*this, h.id, h.incarnation);
        h.server = std::make_unique<ak::hold::HoldServer>(
            h.files, ak::hold::ServerConfig{.server_id = h.id, .data_dir = "/srv/hold"}, *h.sink);
        h.up = true;
        if (h.config) {
            static_cast<void>(h.server->apply_config(*h.config, now));
            if (const auto* r = h.server->replica(vol); r != nullptr) {
                std::ranges::copy(r->intents(), std::back_inserter(h.reopened));
            }
        }
    }

    auto link(End a, End b) -> void {
        _peer[a] = b;
        _peer[b] = a;
    }
    auto unlink(End e) -> void {
        if (const auto it = _peer.find(e); it != _peer.end()) {
            _peer.erase(it->second);
            _pipe_last.erase(it->second);
            _peer.erase(it);
            _pipe_last.erase(e);
        }
    }

    // Everything due now, then the roles, until nothing more happens now.
    [[nodiscard]] auto guest_on(std::uint64_t server) -> Guest* {
        for (auto& g : _guests) {
            if (g->spec.server == server) {
                return g.get();
            }
        }
        return nullptr;
    }
    static auto is_guest(std::uint64_t node) -> bool { return node >= compute; }

    // The operator's actions (tasks 17-18). A move the master refuses as
    // busy (another still running) is tried again later.
    auto act() -> void {
        for (auto it = _pending.begin(); it != _pending.end();) {
            if (now < t0 + it->at || !do_action(*it)) {
                ++it;
            } else {
                it = _pending.erase(it);
            }
        }
        // A detach waits for the guest's last operation, then cuts it off
        // from the controller (a partitioned compute server) and detaches
        // it; once the primary has fenced it, its I/O must fail.
        for (std::size_t i = 0; i < _guests.size(); ++i) {
            auto& g = *_guests[i];
            if (!g.active && !g.partitioned && g.outstanding == 0) {
                g.partitioned = true;
                BOOST_TEST_REQUIRE(master.detach(vol, g.spec.attachment, mnow()).has_value());
            }
            if (g.partitioned && !_fenced_tried.contains(i) &&
                master.generation_fenced(vol, g.generation)) {
                _fenced_tried.insert(i);
                submit(i, true, true);
                submit(i, false, true);
            }
        }
    }

    auto do_action(const Action& a) -> bool {
        const auto secondary = [&] {
            for (const auto& mem : master.volume(vol)->members) {
                if (mem.role == proto::ReplicaRole::secondary) {
                    return mem.server_id;
                }
            }
            return std::uint64_t{0};
        };
        switch (a.kind) {
            case ActionKind::move_primary:
                return master.move_replica(vol, primary(), 0, mnow()).has_value();
            case ActionKind::move_secondary:
                return master.move_replica(vol, secondary(), 0, mnow()).has_value();
            case ActionKind::drain_primary:
            case ActionKind::drain_secondary: {
                if (master.volume(vol)->move) {
                    return false;  // one at a time, so each drains a distinct server
                }
                const auto server = a.kind == ActionKind::drain_primary ? primary() : secondary();
                BOOST_TEST_REQUIRE(master.drain(server).has_value());
                _drains.push_back(server);
                return true;
            }
            case ActionKind::detach_guest:
                _guests.at(a.guest)->active = false;
                return true;
        }
        return true;
    }

    auto settle() -> void {
        for (int guard = 0; guard < 100000; ++guard) {
            bool moved = false;
            for (auto it = _restart.begin(); it != _restart.end();) {
                if (it->second <= now) {
                    start(_holds.at(it->first));
                    it = _restart.erase(it);
                    moved = true;
                } else {
                    ++it;
                }
            }
            while (!_events.empty() && _events.begin()->first.first <= now) {
                auto e = std::move(_events.begin()->second);
                _events.erase(_events.begin());
                deliver(std::move(e));
                moved = true;
            }
            for (auto& g : _guests) {
                g->core.tick(now);
                moved = initiator_io(*g) || moved;
            }
            int leases = 0;
            for (auto& [id, h] : _holds) {
                if (h.up) {
                    h.server->run(now);
                    for (auto& body : h.server->take_reports(now)) {
                        schedule(latency(), Up{.server = id, .body = std::move(body)});
                    }
                    leases += h.server->has_lease(vol, now) ? 1 : 0;
                }
            }
            BOOST_TEST_REQUIRE(leases <= 1);  // never two primaries serving reads
            _min_in_sync = std::min(_min_in_sync, in_sync_or_leaving());
            if (_first_primary == 0) {
                _first_primary = primary();
            }
            // The controller learns of a lost primary from its members;
            // initiators' reports take another path, not modelled here.
            for (auto& g : _guests) {
                static_cast<void>(g->core.take_faults());
            }
            if (!moved && (_events.empty() || _events.begin()->first.first > now)) {
                return;
            }
        }
        BOOST_FAIL("the simulation did not settle at one instant");
    }

    auto deliver(Event e) -> void {
        if (auto* f = std::get_if<Frame>(&e)) {
            if (!_peer.contains(f->to)) {
                return;  // the session ended while the frame was in flight
            }
            const auto frame = proto::decode_hold_frame(f->bytes);
            BOOST_TEST_REQUIRE(frame.has_value());
            if (is_guest(f->to.node)) {
                guest_on(f->to.node)->core.on_frame(f->to.session, *frame, now);
            } else if (auto* h = running(f->to)) {
                h->server->on_frame(f->to.session, *frame, now);
            }
        } else if (auto* d = std::get_if<Dial>(&e)) {
            if (!is_guest(d->from.node) && running(d->from) == nullptr) {
                return;  // the dialler crashed meanwhile
            }
            auto& target = _holds.at(d->to);
            if (!target.up) {
                closed(d->from);
                return;
            }
            const End there{.node = d->to,
                            .incarnation = target.incarnation,
                            .session = target.server->open_session(d->from.node)};
            link(d->from, there);
            if (is_guest(d->from.node)) {
                guest_on(d->from.node)->core.connected(d->from.session, now);
            } else {
                running(d->from)->server->connected(d->from.session, now);
            }
        } else if (auto* c = std::get_if<Closed>(&e)) {
            unlink(c->end);
            closed(c->end);
        } else if (auto* up = std::get_if<Up>(&e)) {
            if (now < _leaderless_until) {
                return;  // the old leader is gone and no new one is elected yet
            }
            master.on_report(
                {.server_id = up->server, .report_seq = 0, .body = std::move(up->body)}, mnow());
        } else if (auto* o = std::get_if<DeliverOp>(&e)) {
            // helm hands the hold role scrubs and deletes; other ops are
            // not modelled.
            auto& h = _holds.at(o->op.server_id);
            if (const auto* sc = std::get_if<proto::ScrubVolume>(&o->op.args);
                sc != nullptr && h.up) {
                h.server->start_scrub(o->op.volume_id, o->op.op_id, o->op.epoch, sc->mib_per_s,
                                      now);
            } else if (const auto* del = std::get_if<proto::DeleteReplica>(&o->op.args);
                       del != nullptr && h.up) {
                h.server->delete_replica(o->op.volume_id, o->op.op_id, o->op.epoch,
                                         del->replica_gen, now);
            }
        } else if (auto* g = std::get_if<Grant>(&e)) {
            if (auto& h = _holds.at(g->server); h.up) {
                h.server->grant_lease(g->volume, g->epoch, now);
            }
        } else if (auto* cfg = std::get_if<Deliver>(&e)) {
            if (is_guest(cfg->server)) {
                // A config for a detached guest's server still goes there,
                // unless that server is cut off.
                if (auto* guest = guest_on(cfg->server); guest != nullptr && !guest->partitioned) {
                    static_cast<void>(guest->core.set_route(cfg->config, now));
                }
                return;
            }
            auto& h = _holds.at(cfg->server);
            if (!h.config || h.config->epoch < cfg->config.epoch) {
                h.config = cfg->config;
            }
            if (h.up) {
                static_cast<void>(h.server->apply_config(cfg->config, now));
            }
        }
    }

    // The hold an end belongs to, if that incarnation is running.
    auto running(End e) -> Hold* {
        auto& h = _holds.at(e.node);
        return h.up && h.incarnation == e.incarnation ? &h : nullptr;
    }

    auto closed(End e) -> void {
        if (is_guest(e.node)) {
            guest_on(e.node)->core.disconnected(e.session, now);
        } else if (auto* h = running(e)) {
            h->server->close_session(e.session);
        }
    }

    // The initiator's side of the network: the session it wants, and its
    // frames.
    auto initiator_io(Guest& g) -> bool {
        bool moved = false;
        const auto t = g.core.target(now);
        if (g.end && (!t || t->session != g.end->session)) {
            hang_up(*g.end);
            g.end.reset();
            moved = true;
        }
        if (t && !g.end) {
            g.end = End{.node = g.spec.server, .incarnation = 0, .session = t->session};
            BOOST_TEST((t->endpoint == endpoint(t->server_id)));
            dial(*g.end, t->server_id);
            moved = true;
        }
        for (auto& f : g.core.take_output()) {
            moved = true;
            if (g.end) {
                send(*g.end, std::move(f));
            }
        }
        return moved;
    }

    // ---- faults -----------------------------------------------------------
    [[nodiscard]] auto primary() const -> std::uint64_t {
        const auto* v = master.volume(vol);
        for (const auto& mem : v->members) {
            if (mem.role == proto::ReplicaRole::primary) {
                return mem.server_id;
            }
        }
        return 0;
    }

    // A crash is survivable while another in-sync replica is left: with
    // two in sync, any hold may go, a joining one or the primary too.
    [[nodiscard]] auto may_crash() const -> bool {
        const auto* v = master.volume(vol);
        return _restart.empty() && !v->failover && in_sync() >= 2 &&
               std::ranges::all_of(_holds, [](const auto& kv) { return kv.second.up; });
    }

    [[nodiscard]] auto in_sync_or_leaving() const -> std::size_t {
        return static_cast<std::size_t>(std::ranges::count_if(
            master.volume(vol)->members,
            [](const auto& mem) { return mem.role != proto::ReplicaRole::joining; }));
    }

    [[nodiscard]] auto in_sync() const -> std::size_t {
        return static_cast<std::size_t>(
            std::ranges::count_if(master.volume(vol)->members, [](const auto& mem) {
                return mem.role == proto::ReplicaRole::primary ||
                       mem.role == proto::ReplicaRole::secondary;
            }));
    }

    // Overwrites a block some write completed on one replica's data file,
    // behind the store's back; each block once, so a good copy remains.
    auto corrupt() -> void {
        std::vector<std::uint64_t> written;
        for (const auto& [id, op] : _ops) {
            if (op.write && op.result && op.result->has_value()) {
                for (std::uint64_t b = op.lba; b < op.lba + op.n; ++b) {
                    if (!_corrupted.contains(b)) {
                        written.push_back(b);
                    }
                }
            }
        }
        if (written.empty()) {
            return;
        }
        const auto lba = written[_rng() % written.size()];
        auto& h = _holds.at(1 + (_rng() % 3));
        const auto* r = h.up ? h.server->replica(vol) : nullptr;
        if (r == nullptr) {
            return;
        }
        auto f =
            h.files.open(std::filesystem::path{"/srv/hold"} /
                             ak::hold::store::replica_dir_name(vol, r->meta().replica_gen) / "data",
                         false);
        BOOST_TEST_REQUIRE(f.has_value());
        const Bytes junk(bs, std::byte{0x5A});
        BOOST_TEST_REQUIRE((*f)->pwrite(lba * bs, junk).has_value());
        _corrupted.insert(lba);
    }

    auto fault() -> void {
        if (_rng() % 2 == 0 && may_crash()) {
            crash(_holds.at(1 + (_rng() % _sc.holds)),
                  std::chrono::milliseconds{300 + _rng() % 3000});
        } else if (!_peer.empty()) {
            // Cut one session.
            auto it = _peer.begin();
            std::advance(it, static_cast<std::ptrdiff_t>(_rng() % _peer.size()));
            const auto a = it->first;
            const auto b = it->second;
            unlink(a);
            schedule(latency(), Closed{.end = a});
            schedule(latency(), Closed{.end = b});
            ++_cuts;
        }
    }

    // Crash a hold, the primary too: its sessions drop, unsynced writes may
    // be lost, and it comes back after `down` from what its files kept.
    auto crash(Hold& h, Clock::duration down) -> void {
        if (h.id == primary()) {
            ++_primary_crashes;
        }
        std::vector<End> ends;
        for (const auto& [e, other] : _peer) {
            if (e.node == h.id && e.incarnation == h.incarnation) {
                ends.push_back(e);
            }
        }
        for (const auto& e : ends) {
            const auto other = _peer.at(e);
            unlink(e);
            schedule(latency() * 10, Closed{.end = other});  // the peer notices later
        }
        h.up = false;
        h.server.reset();
        h.sink.reset();
        h.files.crash(_rng());
        _restart[h.id] = now + down;
        ++_crashes;
    }

    auto heal() -> void {
        for (auto& [id, at] : _restart) {
            at = std::min(at, now);
        }
    }

    [[nodiscard]] auto quiet() const -> bool {
        if (!_restart.empty()) {
            return false;
        }
        if (!_pending.empty() || master.volume(vol)->move ||
            !std::ranges::all_of(_drains, [&](std::uint64_t s) { return master.drained(s); }) ||
            master.pending_ops() != 0) {
            return false;
        }
        const auto p = primary();
        const auto& h = _holds.at(p);
        return in_sync() == 3 && h.up && h.server->replicating(vol) == 0 &&
               h.server->replica(vol) != nullptr &&
               h.server->replica(vol)->meta().capacity_blocks ==
                   master.volume(vol)->spec.capacity_blocks &&
               h.server->queued(vol) == 0 && !h.server->reconciling(vol);
    }

    // ---- the guest ----------------------------------------------------------
    [[nodiscard]] auto outstanding() const -> std::size_t {
        std::size_t n = 0;
        for (const auto& g : _guests) {
            n += g->outstanding;
        }
        return n;
    }

    // One guest operation; `fenced`: a detached guest's, which must fail.
    auto submit(std::size_t guest, std::optional<bool> write = std::nullopt, bool fenced = false)
        -> void {
        auto& g = *_guests.at(guest);
        auto& core = g.core;
        const auto id = _next_op++;
        auto& op = _ops[id];
        op.guest = guest;
        op.write = write.value_or(_rng() % 2 == 0);
        op.expect_failure = fenced || (op.write && g.spec.mode == proto::AttachMode::ro);
        // Once the initiator has the grown capacity, half the I/O goes
        // across the old end.
        const bool across = core.capacity_bytes() >= grown_capacity * bs && _rng() % 2 == 0;
        const std::uint64_t base = across ? window : 0;
        op.lba = base + (_rng() % blocks);
        op.n = std::min<std::uint64_t>(1 + (_rng() % 4), base + blocks - op.lba);
        op.buf.resize(op.n * bs);
        op.invoked = now;
        ++g.outstanding;
        auto done = [this, id, guest](blk::BackendResult r) {
            auto& o = _ops.at(id);
            --_guests.at(guest)->outstanding;
            o.result = r;
            o.completed = now;
        };
        if (op.write) {
            for (std::uint64_t b = 0; b < op.n; ++b) {
                stamp(std::span{op.buf}.subspan(b * bs, bs), id, op.lba + b);
            }
            core.submit_write(op.lba * bs, op.buf, std::move(done), now);
        } else {
            core.submit_read(op.lba * bs, op.buf, std::move(done), now);
        }
    }

    // Per block: a read returns a write that began before the read ended
    // and was not overwritten, entirely, before the read began; it returns
    // the initial zeros only if no write ended before it began.
    auto check_reads() -> void {
        struct W {
            std::uint64_t id;
            Clock::time_point begin;
            Clock::time_point end;
        };
        std::map<std::uint64_t, std::vector<W>> writes;  // by block
        std::map<std::uint64_t, W> by_id;
        for (const auto& [id, op] : _ops) {
            // A write that failed must have left no trace: a read that
            // returns its data finds no writer below.
            if (op.write && op.result && op.result->has_value()) {
                for (std::uint64_t b = op.lba; b < op.lba + op.n; ++b) {
                    const W w{.id = id, .begin = op.invoked, .end = *op.completed};
                    writes[b].push_back(w);
                    by_id[(id << 8U) | b] = w;
                }
            }
        }
        for (const auto& [id, op] : _ops) {
            if (op.write || !op.result || !op.result->has_value()) {
                continue;  // a failed read is check()'s
            }
            for (std::uint64_t b = op.lba; b < op.lba + op.n; ++b) {
                const auto block = std::span{op.buf}.subspan((b - op.lba) * bs, bs);
                const auto got = writer_of(block, b);
                BOOST_TEST_INFO("read " << id << " block " << b);
                BOOST_TEST_REQUIRE(got.has_value());  // no torn or foreign data
                const auto& ws = writes[b];
                if (*got == 0) {
                    BOOST_TEST(
                        std::ranges::none_of(ws, [&](const W& w) { return w.end < op.invoked; }));
                    continue;
                }
                const auto it = by_id.find((*got << 8U) | b);
                BOOST_TEST_REQUIRE((it != by_id.end()));
                const auto& x = it->second;
                BOOST_TEST((x.begin < *op.completed));
                BOOST_TEST(std::ranges::none_of(
                    ws, [&](const W& w) { return x.end < w.begin && w.end < op.invoked; }));
            }
        }
    }

    // Every replica is back in sync and holds what the primary does.
    // Checksums may lag the
    // data only inside extents a replica's intent ring held when it
    // reopened after a crash (a crash can lose checksum updates the ring
    // covers): a read repairs those from a member, and resync rewrites
    // them.
    auto check_replicas() -> void {
        const auto p = primary();
        auto read_all = [&](std::uint64_t id) {
            auto* r = _holds.at(id).server->replica(vol);
            BOOST_TEST_REQUIRE(r != nullptr);
            const std::uint64_t n = master.volume(vol)->spec.capacity_blocks;
            BOOST_TEST_REQUIRE(r->meta().capacity_blocks == n);
            Bytes out(n * bs);
            std::vector<std::uint32_t> crcs(n);
            auto bad = r->read(0, out, crcs);
            BOOST_TEST_REQUIRE(bad.has_value());
            const auto& reopened = _holds.at(id).reopened;
            for (const auto lba : *bad) {
                BOOST_TEST_INFO("bad block " << lba << " on " << id);
                BOOST_TEST(std::ranges::any_of(reopened, [&](const auto& i) {
                    return i.lba <= lba && lba < i.lba + i.blocks;
                }));
            }
            return out;
        };
        const auto expect = read_all(p);
        BOOST_TEST(in_sync() == 3U);
        for (const auto& mem : master.volume(vol)->members) {
            if (mem.server_id != p && mem.role == proto::ReplicaRole::secondary) {
                BOOST_TEST_INFO("replica on " << mem.server_id);
                BOOST_TEST((read_all(mem.server_id) == expect));
            }
        }
    }

    std::map<std::uint64_t, Hold> _holds;
    std::multimap<std::pair<Clock::time_point, std::uint64_t>, Event> _events;
    std::uint64_t _seq{0};
    std::map<End, End> _peer;
    std::map<End, Clock::time_point> _pipe_last;
    std::map<std::uint64_t, Clock::time_point> _restart;
    std::vector<std::unique_ptr<Guest>> _guests;
    std::vector<Action> _pending;
    std::set<std::size_t> _fenced_tried;
    std::vector<std::uint64_t> _drains;
    std::vector<m::KeyGrant> _keys;
    std::size_t _min_in_sync{SIZE_MAX};
    std::uint64_t _first_primary{0};
    std::map<std::uint64_t, Op> _ops;
    std::uint64_t _next_op{1};
    std::size_t _crashes{0};
    std::size_t _primary_crashes{0};
    std::size_t _cuts{0};
    std::set<std::uint64_t> _corrupted;  // LBAs
    Clock::time_point _leaderless_until{};
    std::uint64_t _leader_changes{0};
};

auto HoldSink::send(SessionId session, Bytes frame) -> void {
    _w->send({.node = _id, .incarnation = _incarnation, .session = session}, std::move(frame));
}
auto HoldSink::dial(SessionId session, std::uint64_t server_id,
                    const proto::StorageEndpoint& endpoint_, std::uint16_t port_) -> void {
    BOOST_TEST((endpoint_ == endpoint(server_id)));
    BOOST_TEST(port_ == port);
    _w->dial({.node = _id, .incarnation = _incarnation, .session = session}, server_id);
}
auto HoldSink::hang_up(SessionId session) -> void {
    _w->hang_up({.node = _id, .incarnation = _incarnation, .session = session});
}

auto run_seeds(std::uint64_t first, std::uint64_t count, Params p) -> void {
    if (const auto one = env_number("AK_SIM_SEED")) {
        first = *one;
        count = 1;
    } else if (const auto n = env_number("AK_SIM_SEEDS")) {
        count = *n;
    }
    for (std::uint64_t seed = first; seed < first + count; ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed << " (rerun with AK_SIM_SEED=" << seed << ")") {
            World w{seed, p};
            w.run();
            w.check();
            BOOST_TEST_MESSAGE("seed " << seed << ": " << w.ops() << " ops, " << w.crashes()
                                       << " crashes (" << w.primary_crashes()
                                       << " of the primary), " << w.cuts() << " cuts, "
                                       << w.copied() << " regions copied, " << w.leader_changes()
                                       << " leader changes, epoch " << w.epoch());
        }
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(runs_without_faults, *utf::timeout(sim_case_timeout_seconds)) {
    run_seeds(1, 1,
              {.workload = 5s,
               .settle = 30s,
               .max_latency = 2ms,
               .faults = false,
               .crash_primary = {},
               .grow_at = {},
               .reclass_at = {},
               .corrupt_every = {},
               .leader_change_every = {}});
}

BOOST_AUTO_TEST_CASE(survives_crashes_and_cuts, *utf::timeout(sim_case_timeout_seconds)) {
    run_seeds(100, 4,
              {.workload = 5s,
               .settle = 60s,
               .max_latency = 2ms,
               .faults = true,
               .crash_primary = {},
               .grow_at = {},
               .reclass_at = {},
               .corrupt_every = {},
               .leader_change_every = {}});
}

// kythira EC2 task 9: the controller's leader changes every 1.3 s while
// holds crash, sessions are cut and the primary is lost, and each new
// leader starts from the committed state alone. The run's checks (one
// lease holder at a time, linearizable reads, replicas back in sync) must
// hold as before.
BOOST_AUTO_TEST_CASE(survives_leader_changes, *utf::timeout(sim_case_timeout_seconds)) {
    run_seeds(300, 4,
              {.workload = 6s,
               .settle = 60s,
               .max_latency = 2ms,
               .faults = true,
               .crash_primary = 2s,
               .grow_at = {},
               .reclass_at = {},
               .corrupt_every = {},
               .leader_change_every = 1300ms});
}

BOOST_AUTO_TEST_CASE(grows_and_changes_class_under_load, *utf::timeout(sim_case_timeout_seconds)) {
    // The resize reaches the members first and the initiator after; the
    // guest's writes past the old end start only then, and every one
    // lands on every replica. The class change drops a replica and
    // rebuilds one while I/O goes on (Requirements 10.3-10.4).
    World w{11,
            {.workload = 8s,
             .settle = 60s,
             .max_latency = 2ms,
             .faults = false,
             .crash_primary = {},
             .grow_at = 1s,
             .reclass_at = 2s,
             .corrupt_every = {},
             .leader_change_every = {}}};
    w.run();
    w.check();
    BOOST_TEST(w.master.volume(vol)->spec.capacity_blocks == grown_capacity);
    BOOST_TEST(w.core().capacity_bytes() == grown_capacity * bs);
    BOOST_TEST(w.master.volume(vol)->spec.volume_class.replicas == 3U);
    BOOST_TEST(w.copied() > 0U);  // the third replica was rebuilt
    BOOST_TEST(w.ops_past(capacity) > 0U);
}

BOOST_AUTO_TEST_CASE(grows_while_holds_crash, *utf::timeout(sim_case_timeout_seconds)) {
    run_seeds(200, 3,
              {.workload = 5s,
               .settle = 60s,
               .max_latency = 2ms,
               .faults = true,
               .crash_primary = {},
               .grow_at = 1500ms,
               .reclass_at = {},
               .corrupt_every = {},
               .leader_change_every = {}});
}

BOOST_AUTO_TEST_CASE(scrubs_mend_latent_errors, *utf::timeout(sim_case_timeout_seconds)) {
    // Blocks go bad behind the stores' backs while the guest runs; the
    // controller's scrubs (every 2 s here) find each one and mend it from
    // a good copy, so every replica ends whole (Requirements 5.4-5.5).
    World w{env_number("AK_SIM_SEED").value_or(21),
            {.workload = 6s,
             .settle = 60s,
             .max_latency = 2ms,
             .faults = false,
             .crash_primary = {},
             .grow_at = {},
             .reclass_at = {},
             .corrupt_every = 200ms,
             .leader_change_every = {}}};
    w.run();
    w.check();
    BOOST_TEST(w.corrupted() > 10U);
    BOOST_TEST(w.scrub_found() > 0U);
    BOOST_TEST(w.repaired() == w.scrub_found());
    BOOST_TEST(w.master.pending_ops() == 0U);
}

BOOST_AUTO_TEST_CASE(fails_over_a_lost_primary, *utf::timeout(sim_case_timeout_seconds)) {
    // No other faults: a clean failover, then the old primary comes back
    // as a joining member and is resynced into the set.
    // The workload outlasts the old primary's lease, so the controller
    // replaces it before the end of the run brings it back.
    World w{7,
            {.workload = 8s,
             .settle = 60s,
             .max_latency = 2ms,
             .faults = false,
             .crash_primary = 2s,
             .grow_at = {},
             .reclass_at = {},
             .corrupt_every = {},
             .leader_change_every = {}}};
    const auto first = w.primary_now();
    w.run();
    w.check();
    BOOST_TEST(w.primary_now() != first);
    BOOST_TEST(w.primary_crashes() == 1U);
    BOOST_TEST(w.epoch() >= 3U);
}

// ---- tasks 17-18 ---------------------------------------------------------

auto quiet_params(Clock::duration workload) -> Params {
    return {.workload = workload,
            .settle = 60s,
            .max_latency = 2ms,
            .faults = false,
            .crash_primary = {},
            .grow_at = {},
            .reclass_at = {},
            .corrupt_every = {},
            .leader_change_every = {}};
}

// What every live move must keep (Requirements 8.1, 8.2, 8.5).
auto check_moves(World& w) -> void {
    BOOST_TEST(w.min_in_sync() >= 3U);  // the new replica joins before the old leaves
    BOOST_TEST(w.longest_op() < Clock::duration{1s});  // the guest saw a pause, never an error
    BOOST_TEST(w.master.pending_ops() == 0U);          // every delete answered
}

// Each suite runs as its own ctest entry (tests/CMakeLists.txt), so each
// stays inside ctest's per-test timeout under the sanitizers.
BOOST_AUTO_TEST_SUITE(movement)

BOOST_AUTO_TEST_CASE(moves_the_primary_and_a_secondary_under_load,
                     *utf::timeout(sim_case_timeout_seconds)) {
    // Four servers, three replicas: the primary hands over to a fresh
    // replica on the fourth (Requirement 8.2), then a secondary moves to
    // the server the primary left (8.1). Each source's replica is deleted.
    const auto seed = env_number("AK_SIM_SEED").value_or(31);
    World w{seed,
            quiet_params(8s),
            {.holds = 4,
             .multi_attach = false,
             .guests = {GuestSpec{}},
             .actions = {{.at = 1500ms, .kind = ActionKind::move_primary, .guest = 0},
                         {.at = 4s, .kind = ActionKind::move_secondary, .guest = 0}}}};
    w.run();
    w.check();
    check_moves(w);
    const auto first = w.first_primary();
    BOOST_TEST(w.primary_now() != first);
    const auto members = w.members();
    BOOST_TEST(members.size() == 3U);
    for (std::uint64_t s = 1; s <= 4; ++s) {
        const bool member = std::ranges::find(members, s) != members.end();
        BOOST_TEST_INFO("server " << s);
        BOOST_TEST(w.holds_replica(s) == member);  // left replicas are deleted
    }
    BOOST_TEST(w.copied() > 0U);  // the targets were rebuilt
    BOOST_TEST_MESSAGE(
        "moves: " << w.ops() << " ops, longest "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(w.longest_op()).count()
                  << " ms, epoch " << w.epoch());
}

BOOST_AUTO_TEST_CASE(moves_on_many_seeds, *utf::timeout(sim_case_timeout_seconds)) {
    for (std::uint64_t seed = 300; seed < 300 + env_number("AK_SIM_SEEDS").value_or(2); ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            World w{
                seed,
                quiet_params(6s),
                {.holds = 4,
                 .multi_attach = false,
                 .guests = {GuestSpec{}},
                 .actions = {
                     {.at = std::chrono::milliseconds{500 + (seed % 7) * 300},
                      .kind = seed % 2 == 0 ? ActionKind::move_primary : ActionKind::move_secondary,
                      .guest = 0},
                     {.at = 3s,
                      .kind = seed % 2 == 0 ? ActionKind::move_secondary : ActionKind::move_primary,
                      .guest = 0}}}};
            w.run();
            w.check();
            check_moves(w);
        }
    }
}

BOOST_AUTO_TEST_CASE(drains_two_servers_under_load, *utf::timeout(sim_case_timeout_seconds)) {
    // Five servers: drain the primary's and a secondary's (Requirement
    // 8.4). The controller moves each replica off, one at a time, keeps
    // three in sync throughout, and reports both servers empty once their
    // replicas are deleted.
    World w{env_number("AK_SIM_SEED").value_or(41),
            quiet_params(8s),
            {.holds = 5,
             .multi_attach = false,
             .guests = {GuestSpec{}},
             .actions = {{.at = 1s, .kind = ActionKind::drain_primary, .guest = 0},
                         {.at = 1s, .kind = ActionKind::drain_secondary, .guest = 0}}}};
    w.run();
    w.check();
    check_moves(w);
    BOOST_REQUIRE(w.drained_servers().size() == 2U);
    for (const auto s : w.drained_servers()) {
        BOOST_TEST_INFO("server " << s);
        BOOST_TEST(w.master.drained(s));
        BOOST_TEST(!w.holds_replica(s));
        const auto members = w.members();
        BOOST_TEST((std::ranges::find(members, s) == members.end()));
    }
}

BOOST_AUTO_TEST_CASE(moves_while_unattached, *utf::timeout(sim_case_timeout_seconds)) {
    // Requirement 8.3: the same mechanism with no guest attached.
    World w{51,
            quiet_params(4s),
            {.holds = 4,
             .multi_attach = false,
             .guests = {},
             .actions = {{.at = 500ms, .kind = ActionKind::move_primary, .guest = 0}}}};
    w.run();
    w.check();
    BOOST_TEST(w.min_in_sync() >= 3U);
    BOOST_TEST(w.primary_now() != w.first_primary());
    BOOST_TEST(w.master.pending_ops() == 0U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(multi_attach)

// Three guests on three compute servers, two read-write and one
// read-only, sharing one multi-attach volume (Requirement 4).
auto three_guests() -> std::vector<GuestSpec> {
    return {GuestSpec{.server = compute, .attachment = att, .mode = proto::AttachMode::rw},
            GuestSpec{.server = compute + 1, .attachment = att + 1, .mode = proto::AttachMode::rw},
            GuestSpec{.server = compute + 2, .attachment = att + 2, .mode = proto::AttachMode::ro}};
}

BOOST_AUTO_TEST_CASE(guests_on_three_servers_share_a_volume,
                     *utf::timeout(sim_case_timeout_seconds)) {
    // Overlapping reads and writes from every guest are linearizable per
    // block (4.2); the read-only guest's writes fail and leave nothing
    // (4.3); each attachment got the key on its own server (4.4); and a
    // guest cut off from the controller and detached is fenced while the
    // others carry on without an error (4.5, 6.9).
    World w{env_number("AK_SIM_SEED").value_or(61),
            quiet_params(6s),
            {.holds = 3,
             .multi_attach = true,
             .guests = three_guests(),
             .actions = {{.at = 3s, .kind = ActionKind::detach_guest, .guest = 1}}}};
    w.run();
    w.check();
    for (std::size_t g = 0; g < 3; ++g) {
        BOOST_TEST_INFO("guest " << g);
        BOOST_TEST(w.succeeded(g, false) > 0U);
    }
    BOOST_TEST(w.succeeded(0, true) > 0U);
    BOOST_TEST(w.succeeded(1, true) > 0U);
    BOOST_TEST(w.succeeded(2, true) == 0U);
    BOOST_TEST(w.expected_failures() > 2U);  // ro writes, and the fenced pair
    BOOST_REQUIRE(w.keys().size() == 3U);
    for (std::size_t g = 0; g < 3; ++g) {
        BOOST_TEST(w.keys()[g].server_id == compute + g);
        BOOST_TEST(w.keys()[g].attachment_id == att + g);
    }
}

BOOST_AUTO_TEST_CASE(guests_share_a_volume_through_crashes_and_moves,
                     *utf::timeout(sim_case_timeout_seconds)) {
    // The same three guests while holds crash and sessions are cut, and
    // the primary moves: still one order of writes per block.
    for (std::uint64_t seed = 400; seed < 400 + env_number("AK_SIM_SEEDS").value_or(3); ++seed) {
        BOOST_TEST_CONTEXT("seed " << seed) {
            auto p = quiet_params(5s);
            p.faults = true;
            World w{seed,
                    p,
                    {.holds = 4,
                     .multi_attach = true,
                     .guests = three_guests(),
                     .actions = {{.at = 2s, .kind = ActionKind::move_primary, .guest = 0}}}};
            w.run();
            w.check();
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

// The nightly sweep (ctest -C Nightly -L nightly): many more seeds.
BOOST_AUTO_TEST_CASE(long_sweep, *utf::disabled()) {
    run_seeds(10'000, 500,
              {.workload = 60s,
               .settle = 120s,
               .max_latency = 5ms,
               .faults = true,
               .crash_primary = {},
               .grow_at = {},
               .reclass_at = {},
               .corrupt_every = {},
               .leader_change_every = {}});
}
