// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hold/master/master_state.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <utility>

#include "common/wire.hpp"
#include "proto/volume_op.hpp"

namespace ak::hold::master {

namespace {

constexpr std::uint8_t record_version = 1;

// Reads fields in order; the first failure sticks and every later read
// returns a zero value, so decoders check once at the end.
class In {
public:
    explicit In(std::span<const std::byte> bytes) noexcept : _r{bytes} {}

    [[nodiscard]] auto ok() const noexcept -> bool { return !_error; }
    [[nodiscard]] auto error() const noexcept -> StateError {
        return _error.value_or(StateError::bad_value);
    }
    auto fail(StateError e) noexcept -> void {
        if (!_error) {
            _error = e;
        }
    }
    [[nodiscard]] auto remaining() const noexcept -> std::size_t { return _r.remaining(); }

    auto u8() noexcept -> std::uint8_t { return take(_r.u8()); }
    auto u16() noexcept -> std::uint16_t { return take(_r.le16()); }
    auto u32() noexcept -> std::uint32_t { return take(_r.le32()); }
    auto u64() noexcept -> std::uint64_t { return take(_r.le64()); }
    auto time() noexcept -> Time { return Time{static_cast<Time::rep>(u64())}; }
    auto flag() noexcept -> bool {
        const auto b = u8();
        if (b > 1) {
            fail(StateError::bad_value);
        }
        return b == 1;
    }
    template<std::size_t N> auto array(std::array<std::byte, N>& out) noexcept -> void {
        const auto b = _r.bytes(N);
        if (!b) {
            fail(StateError::truncated);
            return;
        }
        std::ranges::copy(*b, out.begin());
    }
    auto bytes(std::size_t n) noexcept -> std::span<const std::byte> {
        const auto b = _r.bytes(n);
        if (!b) {
            fail(StateError::truncated);
            return {};
        }
        return *b;
    }
    // An enum stored as u8 whose valid values are [lo, hi].
    template<typename E> auto enumeration(std::uint8_t lo, std::uint8_t hi) noexcept -> E {
        const auto b = u8();
        if (b < lo || b > hi) {
            fail(StateError::bad_value);
        }
        return static_cast<E>(b);
    }
    auto version() noexcept -> void {
        if (u8() != record_version) {
            fail(StateError::bad_value);
        }
    }
    auto finish() noexcept -> void {
        if (ok() && _r.remaining() != 0) {
            fail(StateError::trailing);
        }
    }

private:
    template<typename T> auto take(std::expected<T, wire::WireError> v) noexcept -> T {
        if (!v || _error) {
            fail(StateError::truncated);
            return T{};
        }
        return *v;
    }

    wire::Reader _r;
    std::optional<StateError> _error;
};

auto put_time(wire::Writer& w, Time t) -> void {
    w.le64(static_cast<std::uint64_t>(t.count()));
}

auto put_flag(wire::Writer& w, bool b) -> void {
    w.u8(b ? 1 : 0);
}

auto put_qos(wire::Writer& w, const proto::VolumeQos& q) -> void {
    w.le32(q.iops);
    w.le32(q.mib_per_s);
    w.le32(q.burst_iops);
    w.le32(q.burst_mib);
}

auto get_qos(In& in) -> proto::VolumeQos {
    proto::VolumeQos q;
    q.iops = in.u32();
    q.mib_per_s = in.u32();
    q.burst_iops = in.u32();
    q.burst_mib = in.u32();
    return q;
}

auto put_manifest(wire::Writer& w, const std::optional<proto::ManifestName>& m) -> void {
    put_flag(w, m.has_value());
    if (m) {
        w.bytes(*m);
    }
}

auto get_manifest(In& in) -> std::optional<proto::ManifestName> {
    if (!in.flag()) {
        return std::nullopt;
    }
    proto::ManifestName m{};
    in.array(m);
    return m;
}

constexpr auto role_lo = static_cast<std::uint8_t>(proto::ReplicaRole::primary);
constexpr auto role_hi = static_cast<std::uint8_t>(proto::ReplicaRole::leaving);
constexpr auto mode_lo = static_cast<std::uint8_t>(proto::AttachMode::rw);
constexpr auto mode_hi = static_cast<std::uint8_t>(proto::AttachMode::ro);
constexpr auto source_hi = static_cast<std::uint8_t>(proto::SourceKind::mirror);
constexpr auto status_hi = static_cast<std::uint8_t>(SnapshotStatus::failed);

// Collections are counted with u16 (a volume's members, attachments,
// snapshot parts) or u32 (scrubs and the state's record lists).
template<typename C> auto put_count16(wire::Writer& w, const C& c) -> void {
    w.le16(static_cast<std::uint16_t>(c.size()));
}

template<typename C> auto put_count32(wire::Writer& w, const C& c) -> void {
    w.le32(static_cast<std::uint32_t>(c.size()));
}

auto put_record(wire::Writer& w, const std::vector<std::byte>& record) -> void {
    w.le32(static_cast<std::uint32_t>(record.size()));
    w.bytes(record);
}

auto take_record(In& in) -> std::span<const std::byte> {
    const auto n = in.u32();
    return in.bytes(n);
}

template<typename T, typename Decode>
auto take_records(In& in, std::vector<T>& out, Decode decode) -> void {
    const auto n = in.u32();
    for (std::uint32_t i = 0; i < n && in.ok(); ++i) {
        const auto bytes = take_record(in);
        if (!in.ok()) {
            return;
        }
        auto r = decode(bytes);
        if (!r) {
            in.fail(r.error());
            return;
        }
        out.push_back(std::move(*r));
    }
}

template<typename T> auto done(In& in, T value) -> std::expected<T, StateError> {
    in.finish();
    if (!in.ok()) {
        return std::unexpected(in.error());
    }
    return value;
}

}  // namespace

auto to_string(StateError e) noexcept -> const char* {
    switch (e) {
        case StateError::truncated:
            return "truncated";
        case StateError::bad_value:
            return "bad_value";
        case StateError::trailing:
            return "trailing";
    }
    return "unknown";
}

// ---- server ----------------------------------------------------------------

auto encode_server_record(const ServerRecord& r) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.u8(record_version);
    w.le64(r.info.server_id);
    w.bytes(r.info.endpoint);
    w.le16(r.info.port);
    w.le32(r.info.rack);
    w.le32(r.info.power);
    w.le64(r.info.capacity_bytes);
    put_flag(w, r.up);
    put_flag(w, r.draining);
    return out;
}

auto decode_server_record(std::span<const std::byte> bytes)
    -> std::expected<ServerRecord, StateError> {
    In in{bytes};
    in.version();
    ServerRecord r;
    r.info.server_id = in.u64();
    in.array(r.info.endpoint);
    r.info.port = in.u16();
    r.info.rack = in.u32();
    r.info.power = in.u32();
    r.info.capacity_bytes = in.u64();
    r.up = in.flag();
    r.draining = in.flag();
    return done(in, r);
}

// ---- volume ----------------------------------------------------------------

auto encode_volume_record(const Volume& v) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.u8(record_version);
    const auto& spec = v.spec;
    w.le64(spec.volume_id);
    w.le64(spec.lineage_id);
    w.le64(spec.capacity_blocks);
    w.le32(spec.block_size);
    w.u8(spec.volume_class.replicas);
    put_qos(w, spec.volume_class.qos);
    put_flag(w, spec.volume_class.multi_attach_allowed);
    w.u8(spec.volume_class.priority);
    put_flag(w, spec.multi_attach);
    w.u8(static_cast<std::uint8_t>(spec.source.kind));
    w.le32(spec.source.store_id);
    w.le32(spec.source.hydrate_mib_per_s);
    w.bytes(spec.source.manifest_name);

    w.le64(v.epoch);
    w.le32(v.flags);
    put_qos(w, v.qos);
    put_count16(w, v.members);
    for (const auto& m : v.members) {
        w.le64(m.server_id);
        w.u8(static_cast<std::uint8_t>(m.role));
        w.le32(m.replica_gen);
        put_flag(w, m.replacement);
    }
    put_count16(w, v.away);
    for (const auto& a : v.away) {
        w.le64(a.server_id);
        w.le32(a.replica_gen);
        w.le64(a.last_seq);
        put_time(w, a.since);
    }
    put_count16(w, v.attachments);
    for (const auto& a : v.attachments) {
        w.le64(a.attachment_id);
        w.le64(a.server_id);
        w.le32(a.generation);
        w.u8(static_cast<std::uint8_t>(a.mode));
    }
    put_count32(w, v.retired);
    for (const auto& [generation, epoch] : v.retired) {
        w.le32(generation);
        w.le64(epoch);
    }
    w.le32(v.next_generation);
    w.le32(v.next_replica_gen);
    put_flag(w, v.failover);
    put_flag(w, v.move.has_value());
    if (v.move) {
        w.le64(v.move->from);
        w.le64(v.move->to);
        put_flag(w, v.move->handing_over);
        put_flag(w, v.move->demotion_confirmed);
    }
    put_flag(w, v.loss_possible);
    put_manifest(w, v.last_manifest);
    put_count32(w, v.scrubs);
    for (const auto& [key, plan] : v.scrubs) {
        w.le64(key.first);
        w.le32(key.second);
        put_time(w, plan.due);
        w.le64(plan.op_id);
    }
    return out;
}

auto decode_volume_record(std::span<const std::byte> bytes) -> std::expected<Volume, StateError> {
    In in{bytes};
    in.version();
    Volume v;
    auto& spec = v.spec;
    spec.volume_id = in.u64();
    spec.lineage_id = in.u64();
    spec.capacity_blocks = in.u64();
    spec.block_size = in.u32();
    spec.volume_class.replicas = in.u8();
    spec.volume_class.qos = get_qos(in);
    spec.volume_class.multi_attach_allowed = in.flag();
    spec.volume_class.priority = in.u8();
    spec.multi_attach = in.flag();
    spec.source.kind = in.enumeration<proto::SourceKind>(0, source_hi);
    spec.source.store_id = in.u32();
    spec.source.hydrate_mib_per_s = in.u32();
    in.array(spec.source.manifest_name);

    v.epoch = in.u64();
    v.flags = in.u32();
    v.qos = get_qos(in);
    for (std::uint16_t n = in.u16(); n > 0 && in.ok(); --n) {
        Member m;
        m.server_id = in.u64();
        m.role = in.enumeration<proto::ReplicaRole>(role_lo, role_hi);
        m.replica_gen = in.u32();
        m.replacement = in.flag();
        v.members.push_back(m);
    }
    for (std::uint16_t n = in.u16(); n > 0 && in.ok(); --n) {
        AwayReplica a;
        a.server_id = in.u64();
        a.replica_gen = in.u32();
        a.last_seq = in.u64();
        a.since = in.time();
        v.away.push_back(a);
    }
    for (std::uint16_t n = in.u16(); n > 0 && in.ok(); --n) {
        proto::VolumeAttachment a;
        a.attachment_id = in.u64();
        a.server_id = in.u64();
        a.generation = in.u32();
        a.mode = in.enumeration<proto::AttachMode>(mode_lo, mode_hi);
        v.attachments.push_back(a);
    }
    for (std::uint32_t n = in.u32(); n > 0 && in.ok(); --n) {
        const auto generation = in.u32();
        const auto epoch = in.u64();
        // Canonical: ascending generations, each once.
        if (!v.retired.empty() && generation <= v.retired.rbegin()->first) {
            in.fail(StateError::bad_value);
        }
        v.retired.emplace(generation, epoch);
    }
    v.next_generation = in.u32();
    v.next_replica_gen = in.u32();
    v.failover = in.flag();
    if (in.flag()) {
        Move m;
        m.from = in.u64();
        m.to = in.u64();
        m.handing_over = in.flag();
        m.demotion_confirmed = in.flag();
        v.move = m;
    }
    v.loss_possible = in.flag();
    v.last_manifest = get_manifest(in);
    for (std::uint32_t n = in.u32(); n > 0 && in.ok(); --n) {
        const auto server = in.u64();
        const auto gen = in.u32();
        ScrubPlan plan;
        plan.due = in.time();
        plan.op_id = in.u64();
        const std::pair key{server, gen};
        if (!v.scrubs.empty() && key <= v.scrubs.rbegin()->first) {
            in.fail(StateError::bad_value);
        }
        v.scrubs.emplace(key, plan);
    }
    return done(in, std::move(v));
}

// ---- snapshot --------------------------------------------------------------

auto encode_snapshot_record(const Snapshot& s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.u8(record_version);
    w.le64(s.snapshot_id);
    w.le32(s.store_id);
    w.u8(static_cast<std::uint8_t>(s.status));
    put_time(w, s.started);
    put_count16(w, s.parts);
    for (const auto& p : s.parts) {
        w.le64(p.volume_id);
        w.le64(p.lineage_id);
        put_flag(w, p.prepared);
        w.le64(p.cut_seq);
        w.le64(p.uploader);
        put_flag(w, p.upload_sent);
        put_manifest(w, p.manifest);
    }
    return out;
}

auto decode_snapshot_record(std::span<const std::byte> bytes)
    -> std::expected<Snapshot, StateError> {
    In in{bytes};
    in.version();
    Snapshot s;
    s.snapshot_id = in.u64();
    s.store_id = in.u32();
    s.status = in.enumeration<SnapshotStatus>(0, status_hi);
    s.started = in.time();
    for (std::uint16_t n = in.u16(); n > 0 && in.ok(); --n) {
        SnapshotPart p;
        p.volume_id = in.u64();
        p.lineage_id = in.u64();
        p.prepared = in.flag();
        p.cut_seq = in.u64();
        p.uploader = in.u64();
        p.upload_sent = in.flag();
        p.manifest = get_manifest(in);
        s.parts.push_back(p);
    }
    return done(in, std::move(s));
}

// ---- lineage and op --------------------------------------------------------

auto encode_lineage_record(const LineageRecord& l) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.u8(record_version);
    w.le64(l.lineage_id);
    put_flag(w, l.gc_wanted);
    put_flag(w, l.gc_running);
    return out;
}

auto decode_lineage_record(std::span<const std::byte> bytes)
    -> std::expected<LineageRecord, StateError> {
    In in{bytes};
    in.version();
    LineageRecord l;
    l.lineage_id = in.u64();
    l.gc_wanted = in.flag();
    l.gc_running = in.flag();
    return done(in, l);
}

auto encode_op_record(const proto::VolumeOp& op)
    -> std::expected<std::vector<std::byte>, StateError> {
    // The VolumeOp frame wants a key; the master's ops have none until the
    // transport signs them.
    auto keyed = op;
    keyed.key_id = 1;
    keyed.signature = {};
    const auto frame = proto::encode_volume_op(keyed);
    if (!frame || op.key_id != proto::no_key_id) {
        return std::unexpected(StateError::bad_value);
    }
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.u8(record_version);
    w.bytes(*frame);
    return out;
}

auto decode_op_record(std::span<const std::byte> bytes)
    -> std::expected<proto::VolumeOp, StateError> {
    In in{bytes};
    in.version();
    const auto frame = in.bytes(in.remaining());
    if (!in.ok()) {
        return std::unexpected(in.error());
    }
    auto op = proto::decode_volume_op(frame);
    if (!op || op->key_id != 1 ||
        std::ranges::any_of(op->signature, [](std::byte b) { return b != std::byte{0}; })) {
        return std::unexpected(StateError::bad_value);
    }
    op->key_id = proto::no_key_id;
    return *op;
}

// ---- whole state -----------------------------------------------------------

auto encode_master_state(const MasterState& s)
    -> std::expected<std::vector<std::byte>, StateError> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.u8(record_version);
    put_time(w, s.taken);
    w.le64(s.next_op);
    put_count32(w, s.servers);
    for (const auto& r : s.servers) {
        put_record(w, encode_server_record(r));
    }
    put_count32(w, s.volumes);
    for (const auto& v : s.volumes) {
        put_record(w, encode_volume_record(v));
    }
    put_count32(w, s.snapshots);
    for (const auto& snap : s.snapshots) {
        put_record(w, encode_snapshot_record(snap));
    }
    put_count32(w, s.lineages);
    for (const auto& l : s.lineages) {
        put_record(w, encode_lineage_record(l));
    }
    put_count32(w, s.erased);
    for (const auto e : s.erased) {
        w.le64(e);
    }
    put_count32(w, s.ops);
    for (const auto& op : s.ops) {
        auto record = encode_op_record(op);
        if (!record) {
            return std::unexpected(record.error());
        }
        put_record(w, *record);
    }
    return out;
}

auto decode_master_state(std::span<const std::byte> bytes)
    -> std::expected<MasterState, StateError> {
    In in{bytes};
    in.version();
    MasterState s;
    s.taken = in.time();
    s.next_op = in.u64();
    take_records(in, s.servers, decode_server_record);
    take_records(in, s.volumes, decode_volume_record);
    take_records(in, s.snapshots, decode_snapshot_record);
    take_records(in, s.lineages, decode_lineage_record);
    for (std::uint32_t n = in.u32(); n > 0 && in.ok(); --n) {
        s.erased.push_back(in.u64());
    }
    take_records(in, s.ops, decode_op_record);
    return done(in, std::move(s));
}

}  // namespace ak::hold::master
