// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hold/server/server.hpp"

#include <algorithm>
#include <limits>
#include <ranges>
#include <utility>

#include "common/crc32c.hpp"

namespace ak::hold {

namespace {

using proto::HoldOpcode;
using proto::HoldStatus;

auto find_member(const proto::ReplicaConfig& c, std::uint64_t server_id)
    -> const proto::ReplicaMember* {
    const auto it = std::ranges::find(c.members, server_id, &proto::ReplicaMember::server_id);
    return it == c.members.end() ? nullptr : &*it;
}

auto find_attachment(const proto::ReplicaConfig& c, std::uint64_t attachment_id)
    -> const proto::VolumeAttachment* {
    const auto it =
        std::ranges::find(c.attachments, attachment_id, &proto::VolumeAttachment::attachment_id);
    return it == c.attachments.end() ? nullptr : &*it;
}

auto is_hydrate(const proto::HoldHeader& h) noexcept -> bool {
    return (h.flags & proto::hold_flags::hydrate) != 0;
}

auto status_of(store::StoreError e) noexcept -> HoldStatus {
    switch (e) {
        case store::StoreError::bad_request:
            return HoldStatus::range;
        case store::StoreError::bad_crc:
            return HoldStatus::checksum;
        case store::StoreError::not_hydrated:
            return HoldStatus::not_hydrated;
        case store::StoreError::ring_full:
            return HoldStatus::io_suspended;
        default:
            return HoldStatus::io_error;
    }
}

auto all_zero(std::span<const std::byte> b) noexcept -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

auto overlaps(const proto::HoldHeader& a, const proto::HoldHeader& b) noexcept -> bool {
    return a.lba < b.lba + b.blocks && b.lba < a.lba + a.blocks;
}

// Members whose REPL_ACK a write waits for, and that can repair a read.
auto in_sync(proto::ReplicaRole r) noexcept -> bool {
    return r == proto::ReplicaRole::secondary || r == proto::ReplicaRole::leaving;
}

// A copy budget's burst: a tenth of a second (a region may go into debt).
auto copy_depth(double rate) noexcept -> double {
    return rate / 10.0;
}

auto crc_bytes(std::span<const std::uint32_t> crcs) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(crcs.size() * proto::hold_block_crc_size);
    wire::Writer w{out};
    for (const auto c : crcs) {
        w.le32(c);
    }
    return out;
}

}  // namespace

auto to_string(ConfigError e) noexcept -> const char* {
    switch (e) {
        case ConfigError::wrong_server:
            return "wrong_server";
        case ConfigError::stale:
            return "stale";
        case ConfigError::mismatch:
            return "mismatch";
        case ConfigError::store:
            return "store";
    }
    return "unknown";
}

HoldServer::HoldServer(store::FileLayer& files, ServerConfig config, SessionSink& sink)
    : _files{&files},
      _config{std::move(config)},
      _sink{&sink},
      _copy_budget{_config.copy_bytes_per_s, copy_depth(_config.copy_bytes_per_s),
                   Clock::time_point{}},
      _scrub_budget{_config.scrub_bytes_per_s, copy_depth(_config.scrub_bytes_per_s),
                    Clock::time_point{}} {}

// ---- volumes ---------------------------------------------------------------

auto HoldServer::ensure_replica(Volume& v, const proto::ReplicaMember& me)
    -> std::expected<void, ConfigError> {
    const auto& c = v.config;
    if (v.store && v.store->meta().replica_gen == me.replica_gen) {
        return {};
    }
    v.store.reset();
    const auto dir = _config.data_dir / store::replica_dir_name(c.volume_id, me.replica_gen);
    auto s = _files->exists(dir) ? store::ReplicaStore::open(*_files, dir)
                                 : store::ReplicaStore::create(
                                       *_files, dir,
                                       store::ReplicaMeta{.volume_id = c.volume_id,
                                                          .lineage_id = c.lineage_id,
                                                          .replica_gen = me.replica_gen,
                                                          .epoch = c.epoch,
                                                          .role = me.role,
                                                          .capacity_blocks = c.capacity_blocks,
                                                          .block_size = c.block_size,
                                                          .chunk_shift = _config.chunk_shift,
                                                          .source = c.source,
                                                          .header_seq = 1});
    if (!s) {
        return std::unexpected(ConfigError::store);
    }
    const auto& m = (*s)->meta();
    // A smaller replica grows (apply_config); a larger one is another volume's.
    if (m.volume_id != c.volume_id || m.lineage_id != c.lineage_id ||
        m.block_size != c.block_size || m.capacity_blocks > c.capacity_blocks) {
        return std::unexpected(ConfigError::mismatch);
    }
    if (m.epoch > c.epoch) {
        return std::unexpected(ConfigError::stale);
    }
    v.store = std::move(*s);
    return {};
}

auto HoldServer::apply_config(const proto::ReplicaConfig& c, Clock::time_point now)
    -> std::expected<void, ConfigError> {
    _now = now;
    if (c.server_id != _config.server_id) {
        return std::unexpected(ConfigError::wrong_server);
    }
    auto found = _volumes.find(c.volume_id);
    if (found != _volumes.end()) {
        const auto& old = found->second.config;
        if (c.epoch < old.epoch) {
            return std::unexpected(ConfigError::stale);
        }
        if (c.epoch == old.epoch) {
            return {};
        }
        // Volumes only grow (design "QoS and elasticity").
        if (c.lineage_id != old.lineage_id || c.block_size != old.block_size ||
            c.capacity_blocks < old.capacity_blocks) {
            return std::unexpected(ConfigError::mismatch);
        }
    }
    const bool was_primary = found != _volumes.end() && is_primary(found->second);
    const std::uint64_t old_last = was_primary ? found->second.store->last_seq() : 0;
    // Build the new state aside, so a refused config changes nothing.
    Volume next;
    if (found != _volumes.end()) {
        auto& old = found->second;
        next.store = std::move(old.store);
        next.queue = std::move(old.queue);
        next.parked = std::move(old.parked);
        next.limiter = old.limiter;
        next.links = std::move(old.links);
        next.replicating = std::move(old.replicating);
        next.repairs = std::move(old.repairs);
        next.next_request = old.next_request;
        next.committed = old.committed;
        next.seq_floor = old.seq_floor;
        next.reconcile = std::move(old.reconcile);
        next.lease_asked = old.lease_asked;
        next.lease_until = old.lease_until;
        next.dirty = std::move(old.dirty);
        next.copy_budget = old.copy_budget;
        next.synced = old.synced;
        next.from_primary = old.from_primary;
        next.scrub = std::move(old.scrub);
        next.scrubs_done = std::move(old.scrubs_done);
        next.checksum_errors = old.checksum_errors;
        next.checksum_repairs = old.checksum_repairs;
    } else {
        next.copy_budget = TokenBucket{_config.copy_volume_bytes_per_s,
                                       copy_depth(_config.copy_volume_bytes_per_s), now};
    }
    next.heard = now;  // a new epoch: the primary gets primary_timeout to speak
    next.config = c;
    const auto restore = [&] {
        if (found != _volumes.end()) {
            auto& old = found->second;
            old.store = std::move(next.store);
            old.queue = std::move(next.queue);
            old.parked = std::move(next.parked);
            old.links = std::move(next.links);
            old.replicating = std::move(next.replicating);
            old.repairs = std::move(next.repairs);
            old.reconcile = std::move(next.reconcile);
            old.dirty = std::move(next.dirty);
            old.scrub = std::move(next.scrub);
            old.scrubs_done = std::move(next.scrubs_done);
        }
    };
    if (const auto* me = find_member(c, _config.server_id); me != nullptr) {
        if (auto r = ensure_replica(next, *me); !r) {
            restore();
            return r;
        }
        // A resize: the member's files grow before the epoch is recorded,
        // so a replica at the new epoch always holds the new capacity.
        if (next.store->meta().capacity_blocks < c.capacity_blocks &&
            !next.store->grow(c.capacity_blocks)) {
            next.store.reset();
            restore();
            return std::unexpected(ConfigError::store);
        }
        // A mirror target's cut-over (kythira khold task 19): the copier is
        // done, so blocks nobody stored stop awaiting it. Recorded before the
        // epoch, so a replica at the cut-over epoch is never still a target.
        // A replica that is not a target never becomes one.
        const auto kind = next.store->meta().source.kind;
        if (kind == proto::SourceKind::mirror && c.source.kind == proto::SourceKind::none) {
            if (!next.store->end_mirror()) {
                next.store.reset();
                restore();
                return std::unexpected(ConfigError::store);
            }
        } else if (c.source.kind == proto::SourceKind::mirror &&
                   kind != proto::SourceKind::mirror) {
            restore();
            return std::unexpected(ConfigError::mismatch);
        }
        if (next.store->meta().epoch < c.epoch || next.store->meta().role != me->role) {
            if (!next.store->set_epoch(c.epoch, me->role)) {
                next.store.reset();
                restore();
                return std::unexpected(ConfigError::store);
            }
        }
    } else {
        next.store.reset();  // no longer a member: the replica stays until deleted
    }
    if (found == _volumes.end() || found->second.config.qos != c.qos) {
        next.limiter = VolumeLimiter{c.qos, now};
    }
    // A lone primary acknowledged every write it holds (or never did).
    if (next.store && single_replica_primary(next)) {
        next.store->set_commit(next.store->last_seq());
    }
    auto& v = _volumes.insert_or_assign(c.volume_id, std::move(next)).first->second;
    if (v.store) {
        // The controller hears at once that this epoch is applied, and a
        // new primary asks for its lease at once rather than at the next
        // status_interval: a planned handover pauses reads only for the
        // grant's round trip (Requirement 8.2).
        _next_status.reset();
    }
    if (v.scrub) {
        // Asked at the old epoch: asked again (run() ends a scrub this
        // config makes moot).
        v.scrub->bad.insert(std::views::values(v.scrub->asks).begin(),
                            std::views::values(v.scrub->asks).end());
        v.scrub->asks.clear();
        v.scrub->asked_on = 0;
    }
    if (is_primary(v)) {
        if (!was_primary) {
            v.lease_asked.reset();
            v.lease_until = {};
            if (!single_replica_primary(v)) {
                start_reconcile(v, now);
            } else {
                v.committed = v.store->last_seq();
            }
        }
        sync_links(v, now);  // members added, removed or moved
        advance(v);          // a removed member no longer holds writes up
        if (v.reconcile) {
            finish_reconcile(v);  // a removed member no longer owes INTENTS
        }
    } else {
        abandon(v);
        if (was_primary) {
            _reports.emplace_back(proto::DemotionConfirmed{
                .volume_id = c.volume_id, .epoch = c.epoch, .last_seq = old_last, .slot = 0});
        }
    }
    return {};
}

auto HoldServer::single_replica_primary(const Volume& v) const -> bool {
    const auto* p = proto::primary_member(v.config);
    return v.config.members.size() == 1 && p != nullptr && p->server_id == _config.server_id;
}

auto HoldServer::is_primary(const Volume& v) const -> bool {
    const auto* p = proto::primary_member(v.config);
    return v.store && p != nullptr && p->server_id == _config.server_id;
}

auto HoldServer::epoch(std::uint64_t volume_id) const -> std::optional<std::uint64_t> {
    const auto it = _volumes.find(volume_id);
    if (it == _volumes.end()) {
        return std::nullopt;
    }
    return it->second.config.epoch;
}

auto HoldServer::replica(std::uint64_t volume_id) -> store::ReplicaStore* {
    const auto it = _volumes.find(volume_id);
    return it == _volumes.end() ? nullptr : it->second.store.get();
}

auto HoldServer::queued(std::uint64_t volume_id) const -> std::size_t {
    const auto it = _volumes.find(volume_id);
    return it == _volumes.end() ? 0 : it->second.queue.size();
}

auto HoldServer::replicating(std::uint64_t volume_id) const -> std::size_t {
    const auto it = _volumes.find(volume_id);
    return it == _volumes.end() ? 0 : it->second.replicating.size();
}

// ---- sessions --------------------------------------------------------------

auto HoldServer::open_session(std::uint64_t peer_server_id) -> SessionId {
    const SessionId id = _next_session++;
    _sessions.emplace(id, Session{.peer = peer_server_id});
    return id;
}

auto HoldServer::close_session(SessionId id) -> void {
    _sessions.erase(id);
    for (auto& [vid, v] : _volumes) {
        if (v.from_primary == id) {
            v.from_primary = 0;
        }
        if (v.scrub && v.scrub->asked_on == id) {
            v.scrub->bad.insert(std::views::values(v.scrub->asks).begin(),
                                std::views::values(v.scrub->asks).end());
            v.scrub->asks.clear();
            v.scrub->asked_on = 0;
        }
        std::erase_if(v.queue, [id](const Request& r) { return r.session == id; });
        std::erase_if(v.parked, [id](const Request& r) { return r.session == id; });
        for (auto& [sid, l] : v.links) {
            if (l.session != id) {
                continue;
            }
            l.state = Link::State::down;
            l.session = 0;
            l.backoff = true;
            for (auto it = v.repairs.begin(); it != v.repairs.end();) {
                if (it->second.member == sid) {
                    auto rep = std::move(it->second);
                    it = v.repairs.erase(it);
                    finish_repair(v, rep, nullptr);
                } else {
                    ++it;
                }
            }
        }
    }
}

auto HoldServer::connected(SessionId id, Clock::time_point now) -> void {
    static_cast<void>(now);
    const auto sit = _sessions.find(id);
    if (sit == _sessions.end() || !sit->second.outbound) {
        return;
    }
    const auto vit = _volumes.find(sit->second.volume_id);
    if (vit == _volumes.end()) {
        return;
    }
    Volume& v = vit->second;
    const auto lit = v.links.find(sit->second.peer);
    const auto* me = find_member(v.config, _config.server_id);
    if (lit == v.links.end() || lit->second.session != id || me == nullptr) {
        return;
    }
    lit->second.state = Link::State::hello;
    proto::HoldHeader h;
    h.opcode = HoldOpcode::hello;
    h.request_id = v.next_request++;
    h.volume_id = v.config.volume_id;
    h.epoch = v.config.epoch;
    send_link(v, lit->second,
              {.header = h,
               .payload = proto::HoldHello{.role = proto::HoldPeerRole::peer,
                                           .replica_gen = me->replica_gen}});
}

auto HoldServer::check(const Session& s, const proto::HoldHeader& h) const -> Verdict {
    const bool initiator = s.role == proto::HoldPeerRole::initiator;
    if (!s.open || h.volume_id != s.volume_id || h.attachment_id != s.attachment_id ||
        (initiator && h.generation != s.generation)) {
        return {.status = HoldStatus::bad_request};
    }
    const auto it = _volumes.find(h.volume_id);
    if (it == _volumes.end()) {
        return {.status = HoldStatus::unknown_volume};
    }
    const Volume& v = it->second;
    const auto& c = v.config;
    if (h.epoch < c.epoch) {
        return {.status = HoldStatus::stale_epoch};
    }
    if (h.epoch > c.epoch) {
        return {.status = HoldStatus::not_primary, .redirect = true};
    }
    if (!initiator) {
        const auto* peer = find_member(c, s.peer);
        if (peer == nullptr || peer->replica_gen != s.generation) {
            return {.status = HoldStatus::fenced};
        }
        if (find_member(c, _config.server_id) == nullptr) {
            return {.status = HoldStatus::unknown_volume};
        }
        if (h.opcode == HoldOpcode::hello || h.opcode == HoldOpcode::ping) {
            return {};
        }
        if (s.outbound) {
            // A member asking its primary for a good copy (a scrub's READ).
            const auto* primary = proto::primary_member(c);
            if (h.opcode != HoldOpcode::read || primary == nullptr ||
                primary->server_id != _config.server_id) {
                return {.status = HoldStatus::not_primary};
            }
            if (!v.store) {
                return {.status = HoldStatus::io_error};
            }
            if (h.lba + h.blocks > c.capacity_blocks) {
                return {.status = HoldStatus::range};
            }
            return {};
        }
        // Replication and repair reads come from this epoch's primary only.
        const auto* primary = proto::primary_member(c);
        if (primary == nullptr || primary->server_id != s.peer ||
            primary->server_id == _config.server_id) {
            return {.status = HoldStatus::not_primary};
        }
        if (!v.store) {
            return {.status = HoldStatus::io_error};
        }
        if (proto::is_block_opcode(h.opcode) && h.lba + h.blocks > c.capacity_blocks) {
            return {.status = HoldStatus::range};
        }
        return {};
    }
    const auto* att = find_attachment(c, s.attachment_id);
    if (att == nullptr || att->generation != s.generation || att->server_id != s.peer) {
        return {.status = HoldStatus::fenced};
    }
    if ((c.flags & proto::replica_flags::io_suspended) != 0) {
        return {.status = HoldStatus::io_suspended};
    }
    const auto* primary = proto::primary_member(c);
    if (primary == nullptr || primary->server_id != _config.server_id) {
        return {.status = HoldStatus::not_primary, .redirect = true};
    }
    if (!v.store) {
        return {.status = HoldStatus::io_error};
    }
    if (proto::is_block_opcode(h.opcode) && h.lba + h.blocks > c.capacity_blocks) {
        return {.status = HoldStatus::range};
    }
    // A hydrate write stores only what the volume already holds (its
    // source's blocks), so a read-only attachment may hydrate too.
    if (h.opcode == HoldOpcode::write && !is_hydrate(h) && att->mode == proto::AttachMode::ro) {
        return {.status = HoldStatus::read_only};
    }
    return {};
}

auto HoldServer::check_hello(const Session& s, const proto::HoldHeader& h,
                             const proto::HoldHello& hello) const -> Verdict {
    if (s.open) {
        return {.status = HoldStatus::bad_request};
    }
    const bool initiator = hello.role == proto::HoldPeerRole::initiator;
    if (initiator != (h.attachment_id != 0) || initiator != (hello.replica_gen == 0)) {
        return {.status = HoldStatus::bad_request};
    }
    Session as = s;
    as.open = true;
    as.role = hello.role;
    as.volume_id = h.volume_id;
    as.attachment_id = h.attachment_id;
    as.generation = initiator ? h.generation : hello.replica_gen;
    return check(as, h);
}

auto HoldServer::hello(SessionId id, Session& s, const proto::HoldFrame& f) -> void {
    const auto* hello = std::get_if<proto::HoldHello>(&f.payload);
    if (hello == nullptr) {
        respond(id, f.header, HoldStatus::bad_request);
        return;
    }
    const auto verdict = check_hello(s, f.header, *hello);
    if (verdict.status != HoldStatus::ok) {
        refuse(id, f.header, verdict);
        return;
    }
    s.open = true;
    s.role = hello->role;
    s.volume_id = f.header.volume_id;
    s.attachment_id = f.header.attachment_id;
    s.generation =
        s.role == proto::HoldPeerRole::initiator ? f.header.generation : hello->replica_gen;
    Volume& v = _volumes.at(s.volume_id);
    if (const auto* p = proto::primary_member(v.config);
        s.role == proto::HoldPeerRole::peer && p != nullptr && p->server_id == s.peer) {
        v.from_primary = id;  // a scrub's asks go on the newest
    }
    respond(id, f.header, HoldStatus::ok,
            proto::HoldHelloOk{.block_size = v.config.block_size,
                               .capacity_blocks = v.config.capacity_blocks,
                               .commit_seq = v.store ? v.store->commit_seq() : 0});
}

auto HoldServer::on_frame(SessionId id, const proto::HoldFrame& f, Clock::time_point now) -> void {
    _now = now;
    const auto sit = _sessions.find(id);
    if (sit == _sessions.end()) {
        return;
    }
    if (sit->second.outbound) {
        on_link_frame(sit->second, id, f, now);
        return;
    }
    if (proto::is_response(f.header)) {
        // Only a scrub asks anything over an inbound session: its READs.
        const Session& s = sit->second;
        if (const auto vit = _volumes.find(s.volume_id);
            vit != _volumes.end() && s.open && s.role == proto::HoldPeerRole::peer &&
            (f.header.opcode == HoldOpcode::read || f.header.opcode == HoldOpcode::redirect)) {
            on_fill(vit->second, s, id, f);
        }
        return;
    }
    ++_stats.requests;
    Session& s = sit->second;
    const auto& h = f.header;
    if (h.opcode == HoldOpcode::hello) {
        hello(id, s, f);
        return;
    }
    const auto verdict = check(s, h);
    if (verdict.status != HoldStatus::ok) {
        if (const auto* w = std::get_if<proto::ReplWrite>(&f.payload); w != nullptr) {
            respond(id, h, verdict.status, proto::ReplAck{.seq = w->seq});
        } else {
            refuse(id, h, verdict);
        }
        return;
    }
    Volume& v = _volumes.at(h.volume_id);
    const bool initiator = s.role == proto::HoldPeerRole::initiator;
    if (const auto* p = proto::primary_member(v.config);
        !initiator && p != nullptr && p->server_id == s.peer) {
        v.heard = now;
    }
    Request r{
        .session = id, .header = h, .data = {}, .crcs = {}, .block_size = v.config.block_size};
    switch (h.opcode) {
        case HoldOpcode::ping:
            if (const auto* p = std::get_if<proto::HoldPing>(&f.payload);
                p != nullptr && !initiator && v.store) {
                v.store->set_commit(p->commit_seq);  // the primary's commit point
            }
            respond(id, h, HoldStatus::ok,
                    proto::HoldPing{.commit_seq = v.store ? v.store->commit_seq() : 0});
            return;
        case HoldOpcode::read:  // from a peer: the primary repairing a block
            break;
        case HoldOpcode::intents: {  // from a peer: a new primary reconciling
            if (initiator || !v.store) {
                respond(id, h, HoldStatus::bad_request);
                return;
            }
            proto::HoldIntents out;
            for (const auto& i : v.store->intents()) {
                out.entries.push_back({.seq = i.seq, .lba = i.lba, .blocks = i.blocks});
            }
            respond(id, h, HoldStatus::ok, std::move(out));
            return;
        }
        case HoldOpcode::flush:
            if (!initiator) {
                respond(id, h, HoldStatus::bad_request);
                return;
            }
            break;
        case HoldOpcode::write: {
            const auto* d = std::get_if<proto::BlockData>(&f.payload);
            if (!initiator || d == nullptr || d->block_size != v.config.block_size) {
                respond(id, h, HoldStatus::bad_request);
                return;
            }
            if (proto::first_bad_block(*d) != h.blocks) {
                ++_stats.checksum;
                respond(id, h, HoldStatus::checksum);
                return;
            }
            r.data.assign(d->data.begin(), d->data.end());
            r.crcs.resize(h.blocks);
            for (std::size_t i = 0; i < h.blocks; ++i) {
                r.crcs[i] = proto::block_crc(*d, i);
            }
            break;
        }
        case HoldOpcode::repl_write: {
            const auto* w = std::get_if<proto::ReplWrite>(&f.payload);
            if (initiator || w == nullptr || w->op != proto::ReplOp::write || w->seq == 0 ||
                w->data.block_size != v.config.block_size) {
                respond(id, h, HoldStatus::bad_request,
                        proto::ReplAck{.seq = w != nullptr ? w->seq : 0});
                return;
            }
            if (proto::first_bad_block(w->data) != h.blocks) {
                ++_stats.checksum;
                respond(id, h, HoldStatus::checksum, proto::ReplAck{.seq = w->seq});
                return;
            }
            r.data.assign(w->data.data.begin(), w->data.data.end());
            r.crcs.resize(h.blocks);
            for (std::size_t i = 0; i < h.blocks; ++i) {
                r.crcs[i] = proto::block_crc(w->data, i);
            }
            r.seq = w->seq;
            r.commit_seq = w->commit_seq;
            break;
        }
        case HoldOpcode::sync_data: {  // from a peer: the primary copying to a joining member
            const auto* d = std::get_if<proto::SyncData>(&f.payload);
            if (initiator || d == nullptr || d->data.block_size != v.config.block_size) {
                respond(id, h, HoldStatus::bad_request);
                return;
            }
            // As the primary holds them: a bad block stays bad, and a read
            // here finds and repairs it.
            r.data.assign(d->data.data.begin(), d->data.data.end());
            r.crcs.resize(h.blocks);
            for (std::size_t i = 0; i < h.blocks; ++i) {
                r.crcs[i] = proto::block_crc(d->data, i);
            }
            break;
        }
        default:  // write_zeroes, discard and hydrate_fill come later
            respond(id, h, HoldStatus::bad_request);
            return;
    }
    if (v.queue.size() >= _config.max_queue) {
        ++_stats.throttled;
        respond(id, h, HoldStatus::throttled);
        return;
    }
    v.queue.push_back(std::move(r));
}

// ---- serving ---------------------------------------------------------------

auto HoldServer::run(Clock::time_point now) -> void {
    _now = now;
    if (_volumes.empty()) {
        return;
    }
    std::vector<Volume*> order;
    order.reserve(_volumes.size());
    for (auto& [id, v] : _volumes) {
        order.push_back(&v);
    }
    std::ranges::rotate(order, order.begin() + static_cast<std::ptrdiff_t>(_rr % order.size()));
    ++_rr;
    for (auto* v : order) {
        v->held = false;
        if (is_primary(*v)) {
            sync_links(*v, now);
        }
        watch(*v, now);
    }
    for (;;) {
        std::size_t progress = 0;
        for (auto* v : order) {
            progress += serve(*v, _config.quantum, now);
        }
        if (progress == 0) {
            break;
        }
    }
    for (auto* v : order) {
        pump_copies(*v, now);  // what tenant requests leave
        pump_scrub(*v, now);
    }
}

auto HoldServer::serve(Volume& v, std::size_t budget, Clock::time_point now) -> std::size_t {
    std::size_t served = 0;
    std::vector<Request> batch;
    std::size_t batch_bytes = 0;
    const auto flush_batch = [&] {
        if (!batch.empty()) {
            commit(v, batch);
            batch_bytes = 0;
        }
    };
    if (v.reconcile) {
        v.held = !v.queue.empty();  // until every member has answered INTENTS
        return 0;
    }
    while (served < budget && !v.queue.empty()) {
        Request& r = v.queue.front();
        const auto sit = _sessions.find(r.session);
        if (r.session != 0 && sit == _sessions.end()) {
            v.queue.pop_front();
            continue;
        }
        if (r.session == 0 && !is_primary(v)) {
            v.queue.pop_front();  // a reconcile write of a role since lost
            continue;
        }
        if (const auto verdict = r.session == 0 ? Verdict{} : check(sit->second, r.header);
            verdict.status != HoldStatus::ok) {
            if (r.header.opcode == HoldOpcode::repl_write) {
                respond(r.session, r.header, verdict.status, proto::ReplAck{.seq = r.seq});
            } else {
                refuse(r.session, r.header, verdict);
            }
            v.queue.pop_front();
            ++served;
            continue;
        }
        const bool repl = r.header.opcode == HoldOpcode::repl_write;
        // Writes with the hydrate flag too: sequenced, group-committed and
        // replicated like the guest's, so every replica orders them alike.
        const bool plain = r.header.opcode == HoldOpcode::write || repl;
        const std::uint64_t bytes = r.header.opcode == HoldOpcode::flush
                                        ? 0
                                        : std::uint64_t{r.header.blocks} * r.block_size;
        if (!plain || batch.size() >= _config.max_batch_writes ||
            batch_bytes + bytes > _config.max_batch_bytes) {
            flush_batch();  // order: what came before runs first
        }
        if (r.header.opcode == HoldOpcode::read && held_back(v, r, now)) {
            v.parked.push_back(std::move(r));  // later requests go on without it
            v.queue.pop_front();
            continue;
        }
        if (held_back(v, r, now) ||
            (plain && !repl && !v.links.empty() &&
             v.replicating.size() + batch.size() >= _config.max_replicating)) {
            flush_batch();
            v.held = true;  // until a member answers
            break;
        }
        // The primary already shaped what it replicates, and its own
        // reconcile writes are not the guest's.
        if (bytes != 0 && !repl && r.session != 0 && r.header.opcode != HoldOpcode::sync_data &&
            !r.member && !v.limiter.admit(bytes, now)) {
            break;
        }
        Request taken = std::move(r);
        v.queue.pop_front();
        ++served;
        if (plain) {
            batch_bytes += bytes;
            batch.push_back(std::move(taken));
        } else {
            execute(v, taken);
        }
    }
    flush_batch();
    return served;
}

auto HoldServer::commit(Volume& v, std::vector<Request>& batch) -> void {
    if (batch.front().header.opcode == HoldOpcode::repl_write) {
        commit_replicas(v, batch);
        return;
    }
    std::vector<store::ReplicaStore::Write> writes;
    writes.reserve(batch.size());
    std::uint64_t seq = std::max(v.store->last_seq(), v.seq_floor);
    for (const auto& r : batch) {
        writes.push_back({.seq = ++seq,
                          .lba = r.header.lba,
                          .data = r.data,
                          .crcs = r.crcs,
                          .hydrate = is_hydrate(r.header)});
    }
    auto status = HoldStatus::ok;
    if (auto res = v.store->write(writes); res) {
        ++_stats.batches;
        _stats.writes += batch.size();
        for (auto& [key, d] : v.dirty) {  // members away: what they now lack
            for (const auto& r : batch) {
                mark_regions(v, d.chunks, r.header.lba, r.header.blocks);
            }
        }
        if (!v.links.empty()) {
            // Answered once every member holds them (advance).
            const std::uint64_t first = seq - batch.size() + 1;
            for (std::size_t i = 0; i < batch.size(); ++i) {
                v.replicating.push_back(
                    {.request = std::move(batch[i]), .seq = first + i, .at = _now});
            }
            for (auto& [id, l] : v.links) {
                if (l.state == Link::State::open) {
                    for (auto it = v.replicating.end() - static_cast<std::ptrdiff_t>(batch.size());
                         it != v.replicating.end(); ++it) {
                        send_repl(v, l, *it);
                    }
                }
            }
            batch.clear();
            advance(v);
            return;
        }
        v.store->set_commit(seq);
        v.committed = seq;
    } else {
        status = status_of(res.error());
        if (res.error() == store::StoreError::io) {
            ++_stats.io_errors;
            v.store.reset();  // a failed replica is reopened by the next config
        }
    }
    for (const auto& r : batch) {
        respond(r.session, r.header, status);
    }
    batch.clear();
}

auto HoldServer::execute(Volume& v, Request& r) -> void {
    const auto fail = [&](store::StoreError e) {
        if (e == store::StoreError::io) {
            ++_stats.io_errors;
            v.store.reset();
        }
        respond(r.session, r.header, status_of(e));
    };
    switch (r.header.opcode) {
        case HoldOpcode::read: {
            std::vector<std::byte> data(std::size_t{r.header.blocks} * r.block_size);
            std::vector<std::uint32_t> crcs(r.header.blocks);
            auto bad = v.store->read(r.header.lba, data, crcs);
            if (!bad) {
                fail(bad.error());
                return;
            }
            if (!bad->empty()) {
                _stats.checksum += bad->size();
                v.checksum_errors += bad->size();
                // Not from the member asking: its copy is the bad one.
                std::uint64_t except = 0;
                if (const auto sit = _sessions.find(r.session);
                    r.member && sit != _sessions.end()) {
                    except = sit->second.peer;
                }
                if (!is_primary(v)) {
                    // The primary repairing from this copy: it checks each
                    // block it needs against the stored checksums.
                    respond(r.session, r.header, HoldStatus::ok,
                            proto::BlockData{
                                .block_size = r.block_size, .crcs = crc_bytes(crcs), .data = data});
                    return;
                }
                if (start_repair(v, r, *bad, except, std::move(data), std::move(crcs))) {
                    return;
                }
                _stats.unrepairable += bad->size();
                respond(r.session, r.header,
                        r.member ? HoldStatus::checksum : HoldStatus::io_error);
                return;
            }
            const auto crc = crc_bytes(crcs);
            respond(r.session, r.header, HoldStatus::ok,
                    proto::BlockData{.block_size = r.block_size, .crcs = crc, .data = data});
            return;
        }
        case HoldOpcode::flush:
            if (auto f = v.store->flush(); !f) {
                fail(f.error());
                return;
            }
            respond(r.session, r.header, HoldStatus::ok);
            return;
        case HoldOpcode::sync_data:
            if (auto c = v.store->copy(r.header.lba, r.data, r.crcs); !c) {
                fail(c.error());
                return;
            }
            if ((r.header.flags & proto::hold_flags::last) != 0) {
                v.synced = r.session;
                _next_status.reset();  // in sync: tell the controller now (8.5)
            }
            respond(r.session, r.header, HoldStatus::ok);
            return;
        default:
            respond(r.session, r.header, HoldStatus::bad_request);
            return;
    }
}

auto HoldServer::next_wake(Clock::time_point now) const -> std::optional<Clock::time_point> {
    std::optional<Clock::time_point> wake;
    const auto at = [&](Clock::time_point t) { wake = wake ? std::min(*wake, t) : t; };
    for (const auto& [id, v] : _volumes) {
        if (!v.queue.empty() && !v.held) {
            at(now + v.limiter.wait());
        }
        for (const auto& [sid, l] : v.links) {
            if (l.state == Link::State::down) {
                at(l.backoff ? now : std::max(now, l.redial_at));
            } else if (l.state == Link::State::open) {
                at(std::max(now, l.next_ping));
            }
            const bool reported = std::ranges::contains(v.timeout_reported, sid);
            if (!reported && !v.replicating.empty() && l.acked < v.replicating.front().seq) {
                at(std::max(now, v.replicating.front().at + _config.member_timeout));
            }
            if (!reported && v.reconcile && !l.intents_answered) {
                at(std::max(now, v.reconcile->started + _config.member_timeout));
            }
        }
        if (const auto* p = proto::primary_member(v.config);
            p != nullptr && v.store && p->server_id != _config.server_id && !v.primary_reported) {
            at(std::max(now, v.heard + _config.primary_timeout));
        }
        if (v.queue.empty() && !v.reconcile && is_primary(v) &&
            std::ranges::any_of(v.links,
                                [&](const auto& kv) { return copy_ready(v, kv.second); })) {
            at(now + std::max(_copy_budget.wait(), v.copy_budget.wait()));
        }
        if (const auto t = scrub_due(v); t) {
            at(std::max(now, *t));
        }
    }
    if (_next_status) {
        at(std::max(now, *_next_status));  // the caller takes reports
    }
    return wake;
}

// ---- replication -----------------------------------------------------------

auto HoldServer::held_back(const Volume& v, const Request& r, Clock::time_point now) const -> bool {
    const auto& h = r.header;
    if (h.opcode == HoldOpcode::read) {
        // Not without a lease (another primary may be serving), nor before
        // an overlapping write is answered: it might still be rolled back.
        // Only a tenant's read needs the lease. A member's READ takes a
        // copy only from the primary of its own epoch, and a primary's
        // repair READ to a member finds no lease there (members hold
        // none), so waiting for one would park it for good.
        return (!r.member && is_primary(v) && !lease_valid(v, now)) ||
               std::ranges::any_of(v.replicating, [&](const Replicating& w) {
                   return overlaps(w.request.header, h);
               });
    }
    if (h.opcode == HoldOpcode::write) {
        // Not under a repair, which would write the older copy back over it.
        return std::ranges::any_of(
            v.repairs, [&](const auto& kv) { return overlaps(kv.second.request.header, h); });
    }
    return false;
}

auto HoldServer::sync_links(Volume& v, Clock::time_point now) -> void {
    const auto& c = v.config;
    if (!is_primary(v)) {
        abandon(v);
        return;
    }
    for (auto it = v.links.begin(); it != v.links.end();) {
        const auto* m = find_member(c, it->first);
        if (m == nullptr || m->replica_gen != it->second.member.replica_gen ||
            m->endpoint != it->second.member.endpoint || m->port != it->second.member.port) {
            if (m == nullptr) {
                record_dirty(v, it->second, now);  // removed: it may come back
            }
            drop_link(v, it->second, now);
            it = v.links.erase(it);
        } else {
            it->second.member.role = m->role;
            if (m->role != proto::ReplicaRole::joining) {
                it->second.copy.reset();  // in sync now
            }
            ++it;
        }
    }
    const std::chrono::seconds window{c.resync_window_s};
    std::erase_if(v.dirty, [&](const auto& kv) { return now - kv.second.since > window; });
    for (const auto& m : c.members) {
        if (m.server_id == _config.server_id) {
            continue;
        }
        auto [it, added] = v.links.try_emplace(m.server_id);
        Link& l = it->second;
        if (added) {
            l.member = m;
        }
        if (l.state == Link::State::open && now >= l.next_ping) {
            l.next_ping = now + _config.ping_interval;
            proto::HoldHeader h;
            h.opcode = HoldOpcode::ping;
            h.request_id = v.next_request++;
            h.volume_id = c.volume_id;
            h.epoch = c.epoch;
            send_link(v, l, {.header = h, .payload = proto::HoldPing{.commit_seq = v.committed}});
        }
        if (l.backoff) {
            l.backoff = false;
            l.redial_at = now + _config.redial_backoff;
        }
        if (l.state != Link::State::down || now < l.redial_at) {
            continue;
        }
        const SessionId id = _next_session++;
        _sessions.emplace(id, Session{.peer = m.server_id,
                                      .open = false,
                                      .role = proto::HoldPeerRole::peer,
                                      .volume_id = c.volume_id,
                                      .attachment_id = 0,
                                      .generation = m.replica_gen,
                                      .outbound = true});
        l.session = id;
        l.state = Link::State::dialing;
        _sink->dial(id, m.server_id, m.endpoint, m.port);
    }
}

auto HoldServer::drop_link(Volume& v, Link& l, Clock::time_point now) -> void {
    if (l.session != 0) {
        const SessionId id = l.session;
        _sessions.erase(id);
        l.session = 0;
        _sink->hang_up(id);
    }
    l.state = Link::State::down;
    l.backoff = false;
    l.redial_at = now + _config.redial_backoff;
    for (auto it = v.repairs.begin(); it != v.repairs.end();) {
        if (it->second.member == l.member.server_id) {
            auto rep = std::move(it->second);
            it = v.repairs.erase(it);
            finish_repair(v, rep, nullptr);
        } else {
            ++it;
        }
    }
}

auto HoldServer::send_link(Volume& v, Link& l, proto::HoldFrame f) -> void {
    static_cast<void>(v);
    if (auto frame = proto::encode_hold_frame(f); frame && l.session != 0) {
        _sink->send(l.session, std::move(*frame));
    }
}

auto HoldServer::send_repl(Volume& v, Link& l, const Replicating& w) -> void {
    const auto& r = w.request;
    proto::HoldHeader h;
    h.opcode = HoldOpcode::repl_write;
    h.request_id = w.seq;
    h.volume_id = v.config.volume_id;
    h.epoch = v.config.epoch;
    h.lba = r.header.lba;
    h.blocks = r.header.blocks;
    h.flags = r.header.flags & proto::hold_flags::hydrate;  // a hydrate write stays one
    const auto crcs = crc_bytes(r.crcs);
    send_link(v, l,
              {.header = h,
               .payload = proto::ReplWrite{
                   .seq = w.seq,
                   .commit_seq = std::min(v.committed, w.seq - 1),
                   .op = proto::ReplOp::write,
                   .data = {.block_size = r.block_size, .crcs = crcs, .data = r.data}}});
}

auto HoldServer::on_link_frame(Session& s, SessionId id, const proto::HoldFrame& f,
                               Clock::time_point now) -> void {
    if (!proto::is_response(f.header)) {
        member_read(s, id, f);
        return;
    }
    const auto vit = _volumes.find(s.volume_id);
    if (vit == _volumes.end()) {
        return;
    }
    Volume& v = vit->second;
    const auto lit = v.links.find(s.peer);
    if (lit == v.links.end() || lit->second.session != id) {
        return;
    }
    Link& l = lit->second;
    const bool ok = f.header.status == HoldStatus::ok;
    switch (f.header.opcode) {
        case HoldOpcode::hello_ok:
            if (!ok || l.state != Link::State::hello) {
                drop_link(v, l, now);  // the member is at another epoch: retry later
                return;
            }
            s.open = true;
            l.state = Link::State::open;
            l.next_ping = now + _config.ping_interval;
            if (const auto* ok_ = std::get_if<proto::HoldHelloOk>(&f.payload)) {
                l.commit_seen = ok_->commit_seq;
            }
            if (l.member.role == proto::ReplicaRole::joining) {
                // A copy starts, or goes on from what the member has not
                // acknowledged, with the marker sent again on this session.
                if (!l.copy) {
                    l.copy = Copy{};
                }
                auto& c = *l.copy;
                for (const auto& [rid, region] : c.sent) {
                    c.todo.insert(region);
                }
                c.sent.clear();
                c.marker = 0;
                c.finished = false;
            }
            if ((v.reconcile && !l.intents_answered) || (l.copy && !l.copy->planned)) {
                ask_intents(v, l);
            }
            for (const auto& w : v.replicating) {
                if (w.seq > l.acked) {
                    send_repl(v, l, w);  // in order, what it may not have
                }
            }
            return;
        case HoldOpcode::repl_ack: {
            const auto* ack = std::get_if<proto::ReplAck>(&f.payload);
            if (!ok || ack == nullptr || l.state != Link::State::open) {
                drop_link(v, l, now);  // resent on the next session
                return;
            }
            l.acked = std::max(l.acked, ack->seq);
            advance(v);
            return;
        }
        case HoldOpcode::ping:
            return;
        case HoldOpcode::intents: {
            const auto* in = std::get_if<proto::HoldIntents>(&f.payload);
            const bool for_reconcile = v.reconcile && !l.intents_answered;
            const bool for_copy = l.copy && !l.copy->planned;
            if (!ok || in == nullptr || (!for_reconcile && !for_copy) ||
                f.header.request_id != l.intents_asked) {
                drop_link(v, l, now);  // asked again on the next session
                return;
            }
            if (for_copy) {
                plan_copy(v, l, *in);
            }
            if (!for_reconcile) {
                return;
            }
            l.intents_answered = true;
            auto& rec = *v.reconcile;
            rec.commit = std::max(rec.commit, l.commit_seen);
            for (const auto& i : in->entries) {
                rec.base = std::max(rec.base, i.seq);
                rec.extents.push_back(i);
            }
            finish_reconcile(v);
            return;
        }
        case HoldOpcode::sync_data: {
            if (!ok || !l.copy || l.state != Link::State::open) {
                drop_link(v, l, now);  // the rest goes on the next session
                return;
            }
            auto& c = *l.copy;
            if (c.marker != 0 && f.header.request_id == c.marker) {
                c.finished = true;
            } else {
                c.sent.erase(f.header.request_id);
            }
            return;
        }
        case HoldOpcode::read: {
            const auto rit = v.repairs.find(f.header.request_id);
            if (rit != v.repairs.end() && rit->second.member == l.member.server_id) {
                auto rep = std::move(rit->second);
                v.repairs.erase(rit);
                finish_repair(v, rep, &f);
            }
            return;
        }
        default:
            drop_link(v, l, now);
            return;
    }
}

auto HoldServer::advance(Volume& v) -> void {
    std::uint64_t done = 0;
    while (!v.replicating.empty()) {
        auto& w = v.replicating.front();
        const bool everywhere =
            std::ranges::all_of(v.links, [&](const auto& kv) { return kv.second.acked >= w.seq; });
        if (!everywhere) {
            break;
        }
        respond(w.request.session, w.request.header, HoldStatus::ok);
        ++_stats.replicated;
        done = w.seq;
        v.replicating.pop_front();
    }
    if (done != 0) {
        v.committed = done;
        if (v.store) {
            v.store->set_commit(done);
        }
        unpark(v);
    }
}

auto HoldServer::unpark(Volume& v) -> void {
    // Back to the front, in order; run() parks any still held back.
    v.queue.insert(v.queue.begin(), std::make_move_iterator(v.parked.begin()),
                   std::make_move_iterator(v.parked.end()));
    v.parked.clear();
}

auto HoldServer::abandon(Volume& v) -> void {
    // No longer the primary: the initiators resend to the one that is.
    for (auto& w : v.replicating) {
        refuse(w.request.session, w.request.header,
               {.status = HoldStatus::not_primary, .redirect = true});
    }
    v.replicating.clear();
    v.reconcile.reset();
    v.dirty.clear();  // another primary takes the writes from here
    v.lease_asked.reset();
    v.lease_until = {};
    for (auto& [id, rep] : v.repairs) {
        if (rep.request.scrub && v.scrub) {
            // Asked of the new primary instead.
            v.scrub->bad.insert(rep.bad.begin(), rep.bad.end());
            v.scrub->repairing -= std::min<std::size_t>(v.scrub->repairing, 1);
        }
        respond(rep.request.session, rep.request.header, HoldStatus::io_error);
    }
    v.repairs.clear();
    unpark(v);  // the fencing checks refuse them
    for (auto& [id, l] : v.links) {
        if (l.session != 0) {
            _sessions.erase(l.session);
            _sink->hang_up(l.session);
        }
    }
    v.links.clear();
}

auto HoldServer::commit_replicas(Volume& v, std::vector<Request>& batch) -> void {
    const auto* me = find_member(v.config, _config.server_id);
    const bool joining = me != nullptr && me->role == proto::ReplicaRole::joining;
    if (const auto sit = _sessions.find(batch.front().session);
        joining && sit != _sessions.end() && !sit->second.replicated &&
        batch.front().seq != v.store->last_seq() + 1) {
        // A joining member takes up the stream where it is: what it held
        // before is in the copy (its intents were asked first).
        if (auto res = v.store->rebase(batch.front().seq - 1); !res) {
            if (res.error() == store::StoreError::io) {
                ++_stats.io_errors;
                v.store.reset();
            }
            for (const auto& r : batch) {
                respond(r.session, r.header, status_of(res.error()), proto::ReplAck{.seq = r.seq});
            }
            batch.clear();
            return;
        }
    }
    std::uint64_t commit = 0;
    for (const auto& r : batch) {
        commit = std::max(commit, r.commit_seq);
    }
    v.store->set_commit(commit);
    std::vector<HoldStatus> status(batch.size(), HoldStatus::ok);
    std::vector<store::ReplicaStore::Write> writes;
    std::vector<std::size_t> written;
    std::vector<store::ReplicaStore::Write> again;
    std::vector<std::size_t> rewritten;
    std::uint64_t last = v.store->last_seq();
    for (std::size_t i = 0; i < batch.size(); ++i) {
        const auto& r = batch[i];
        if (r.seq <= last) {
            // A resend. Above the commit point it may be one a crash tore
            // here (still in the ring): write it again; else it is durable.
            if (r.seq > v.store->commit_seq() && r.seq <= v.store->last_seq()) {
                again.push_back({.seq = r.seq,
                                 .lba = r.header.lba,
                                 .data = r.data,
                                 .crcs = r.crcs,
                                 .hydrate = is_hydrate(r.header)});
                rewritten.push_back(i);
            }
            continue;
        }
        // A gap means writes this replica never saw, except on a session's
        // first REPL_WRITE: a primary that has just taken the role numbers
        // its writes above every seq any replica holds, and one that only
        // reconnected resends from this replica's last acknowledgement.
        const auto sit = _sessions.find(r.session);
        const bool first = sit != _sessions.end() && !sit->second.replicated;
        if (r.seq != last + 1 && !first) {
            status[i] = HoldStatus::bad_request;
            continue;
        }
        if (sit != _sessions.end()) {
            sit->second.replicated = true;
        }
        writes.push_back({.seq = r.seq,
                          .lba = r.header.lba,
                          .data = r.data,
                          .crcs = r.crcs,
                          .hydrate = is_hydrate(r.header)});
        written.push_back(i);
        last = r.seq;
    }
    if (!again.empty()) {
        if (auto res = v.store->rewrite(again); !res) {
            for (const auto i : rewritten) {
                status[i] = status_of(res.error());
            }
            for (const auto i : written) {
                status[i] = status_of(res.error());  // not after a failed rewrite
            }
            writes.clear();
            if (res.error() == store::StoreError::io) {
                ++_stats.io_errors;
                v.store.reset();
            }
        }
    }
    if (!writes.empty()) {
        if (auto res = v.store->write(writes); res) {
            ++_stats.batches;
            _stats.writes += writes.size();
        } else {
            for (const auto i : written) {
                status[i] = status_of(res.error());
            }
            if (res.error() == store::StoreError::io) {
                ++_stats.io_errors;
                v.store.reset();
            }
        }
    }
    for (std::size_t i = 0; i < batch.size(); ++i) {
        respond(batch[i].session, batch[i].header, status[i], proto::ReplAck{.seq = batch[i].seq});
    }
    batch.clear();
}

auto HoldServer::start_repair(Volume& v, Request& r, std::vector<std::uint64_t> bad,
                              std::uint64_t except, std::vector<std::byte> data,
                              std::vector<std::uint32_t> crcs) -> bool {
    if (!is_primary(v) || bad.empty()) {
        return false;
    }
    const auto it = std::ranges::find_if(v.links, [except](const auto& kv) {
        return kv.first != except && kv.second.state == Link::State::open &&
               in_sync(kv.second.member.role);
    });
    if (it == v.links.end()) {
        return false;
    }
    std::ranges::sort(bad);
    proto::HoldHeader h;
    h.opcode = HoldOpcode::read;
    h.request_id = v.next_request++;
    h.volume_id = v.config.volume_id;
    h.epoch = v.config.epoch;
    h.lba = bad.front();  // only the span of the bad blocks
    h.blocks = static_cast<std::uint32_t>(bad.back() - bad.front() + 1);
    v.repairs.emplace(h.request_id, Repair{.request = std::move(r),
                                           .bad = std::move(bad),
                                           .member = it->first,
                                           .lba = h.lba,
                                           .blocks = h.blocks,
                                           .data = std::move(data),
                                           .crcs = std::move(crcs)});
    send_link(v, it->second, {.header = h, .payload = {}});
    return true;
}

auto HoldServer::finish_repair(Volume& v, Repair& rep, const proto::HoldFrame* f) -> void {
    const auto& h = rep.request.header;
    const std::uint32_t bs = rep.request.block_size;
    const auto* d = f != nullptr && f->header.status == HoldStatus::ok
                        ? std::get_if<proto::BlockData>(&f->payload)
                        : nullptr;
    const bool answered = d != nullptr && v.store && d->block_size == bs &&
                          f->header.lba == rep.lba && f->header.blocks == rep.blocks &&
                          d->data.size() == std::size_t{rep.blocks} * bs;
    // Each bad block on its own: the member returns its copy as it holds
    // it, and only the blocks asked for must be good there.
    std::size_t mended = 0;
    for (std::size_t i = 0; answered && v.store && i < rep.bad.size(); ++i) {
        const auto b = rep.bad[i] - rep.lba;
        const auto block = d->data.subspan(b * bs, bs);
        const auto crc = proto::block_crc(*d, b);
        const bool unwritten = crc == 0 && v.store->past_source(rep.bad[i]) && all_zero(block);
        if (crc32c::of(block) != crc && !unwritten) {
            continue;  // bad there too
        }
        if (auto r = v.store->repair(rep.bad[i], block, crc); !r) {
            if (r.error() == store::StoreError::io) {
                ++_stats.io_errors;
                v.store.reset();
            }
            continue;
        }
        if (!rep.data.empty()) {
            const auto at = rep.bad[i] - h.lba;
            std::ranges::copy(block, rep.data.begin() + static_cast<std::ptrdiff_t>(at * bs));
            rep.crcs[at] = crc;
        }
        ++mended;
    }
    unpark(v);  // writes held behind the repair go on
    _stats.repaired += mended;
    v.checksum_repairs += mended;
    const std::size_t left = rep.bad.size() - mended;
    if (rep.request.scrub && v.scrub) {
        auto& sc = *v.scrub;
        sc.repairing -= std::min<std::size_t>(sc.repairing, 1);
        // Lost on the way, or refused for a reason other than the copy
        // itself: asked again.
        const bool retry = left != 0 && v.store && !answered &&
                           (f == nullptr || (f->header.status != HoldStatus::checksum &&
                                             f->header.status != HoldStatus::io_error));
        if (retry) {
            sc.bad.insert(rep.bad.begin(), rep.bad.end());
            sc.ask_at = _now + _config.scrub_retry;
            return;
        }
        sc.unrepairable += left;
    }
    if (left != 0) {
        _stats.unrepairable += left;
        respond(rep.request.session, h,
                rep.request.member ? HoldStatus::checksum : HoldStatus::io_error);
        return;
    }
    respond(rep.request.session, h, HoldStatus::ok,
            proto::BlockData{.block_size = bs, .crcs = crc_bytes(rep.crcs), .data = rep.data});
}

// ---- resync and rebuild ----------------------------------------------------

auto HoldServer::region_blocks(const Volume& v) const -> std::uint64_t {
    const std::uint64_t bs = v.config.block_size;
    const std::uint8_t shift = v.store ? v.store->meta().chunk_shift : _config.chunk_shift;
    const std::uint64_t most =
        std::min<std::uint64_t>(proto::max_hold_blocks, proto::max_hold_data_bytes / bs);
    return std::clamp<std::uint64_t>((std::uint64_t{1} << shift) / bs, 1, most);
}

auto HoldServer::mark_regions(const Volume& v, std::set<std::uint64_t>& regions, std::uint64_t lba,
                              std::uint64_t blocks) const -> void {
    const std::uint64_t end = std::min(lba + blocks, v.config.capacity_blocks);
    if (lba >= end) {
        return;
    }
    const std::uint64_t rb = region_blocks(v);
    for (std::uint64_t r = lba / rb; r <= (end - 1) / rb; ++r) {
        regions.insert(r);
    }
}

auto HoldServer::record_dirty(Volume& v, const Link& l, Clock::time_point now) -> void {
    const std::pair key{l.member.server_id, l.member.replica_gen};
    v.dirty.erase(key);
    const auto regions = (v.config.capacity_blocks + region_blocks(v) - 1) / region_blocks(v);
    const bool copied = l.member.role == proto::ReplicaRole::joining && l.copy && l.copy->planned &&
                        (!l.copy->scan || *l.copy->scan >= regions);
    if (!in_sync(l.member.role) && !copied) {
        return;  // it holds nothing a partial copy could finish
    }
    Volume::Dirty d{.chunks = {}, .since = now};
    for (const auto& w : v.replicating) {
        if (w.seq > l.acked) {
            mark_regions(v, d.chunks, w.request.header.lba, w.request.header.blocks);
        }
    }
    if (l.copy) {
        d.chunks.insert(l.copy->todo.begin(), l.copy->todo.end());
        for (const auto& [rid, region] : l.copy->sent) {
            d.chunks.insert(region);
        }
    }
    v.dirty.emplace(key, std::move(d));
}

auto HoldServer::plan_copy(Volume& v, Link& l, const proto::HoldIntents& theirs) -> void {
    auto& c = *l.copy;
    c.planned = true;
    const std::pair key{l.member.server_id, l.member.replica_gen};
    const std::chrono::seconds window{v.config.resync_window_s};
    const auto it = v.dirty.find(key);
    const bool partial = it != v.dirty.end() && _now - it->second.since <= window;
    if (partial) {
        c.todo.insert(it->second.chunks.begin(), it->second.chunks.end());
    } else {
        c.scan = 0;  // every region ever written
    }
    v.dirty.erase(key);
    for (const auto& i : theirs.entries) {
        // Whatever it holds there, ours wins (a full copy finds them in
        // its walk, written here or not).
        mark_regions(v, partial ? c.todo : c.holes, i.lba, i.blocks);
    }
}

auto HoldServer::copy_ready(const Volume& v, const Link& l) const -> bool {
    if (l.state != Link::State::open || !l.copy || !l.copy->planned || l.copy->finished ||
        l.copy->marker != 0) {
        return false;
    }
    const auto& c = *l.copy;
    const auto regions = (v.config.capacity_blocks + region_blocks(v) - 1) / region_blocks(v);
    const bool more = !c.todo.empty() || (c.scan && *c.scan < regions);
    return more ? c.sent.size() < _config.copy_window : c.sent.empty();
}

auto HoldServer::pump_copies(Volume& v, Clock::time_point now) -> void {
    // Lowest priority: only what tenant requests leave (Requirement 7.4).
    if (!is_primary(v) || v.reconcile || !v.queue.empty()) {
        return;
    }
    _copy_budget.refill(now);
    v.copy_budget.refill(now);
    const std::uint64_t rb = region_blocks(v);
    const std::uint64_t cap = v.config.capacity_blocks;
    const std::uint64_t regions = (cap + rb - 1) / rb;
    constexpr std::size_t max_scan = 4096;  // regions looked at per pass, so run() stays short
    for (auto& [sid, l] : v.links) {
        if (!copy_ready(v, l)) {
            continue;
        }
        auto& c = *l.copy;
        std::size_t scanned = 0;
        while (c.sent.size() < _config.copy_window && _copy_budget.ready() &&
               v.copy_budget.ready()) {
            std::uint64_t region = 0;
            if (!c.todo.empty()) {
                region = *c.todo.begin();
                c.todo.erase(c.todo.begin());
            } else if (c.scan && *c.scan < regions && scanned++ < max_scan) {
                region = (*c.scan)++;
                auto w = v.store->written(region * rb, std::min(rb, cap - (region * rb)));
                if (!w) {
                    ++_stats.io_errors;
                    v.store.reset();  // a failed replica is reopened by the next config
                    return;
                }
                if (!*w && !c.holes.contains(region)) {
                    continue;  // never written: a hole there too
                }
            } else {
                break;
            }
            send_copy(v, l, region * rb, std::min(rb, cap - (region * rb)), false);
            if (!v.store) {
                return;
            }
        }
        if (c.todo.empty() && (!c.scan || *c.scan >= regions) && c.sent.empty() &&
            _copy_budget.ready() && v.copy_budget.ready()) {
            // The marker: one block already copied, sent again with `last`.
            if (send_copy(v, l, c.tail, 1, true) == 0) {
                if (!v.store) {
                    return;
                }
                // Block 0 awaits hydration and nothing was copied: wait for
                // the next session (hydration reaches members later).
                c.marker = std::numeric_limits<std::uint64_t>::max();
            }
        }
    }
}

auto HoldServer::send_copy(Volume& v, Link& l, std::uint64_t lba, std::uint64_t blocks, bool last)
    -> std::size_t {
    const std::uint32_t bs = v.config.block_size;
    auto& c = *l.copy;
    const std::uint64_t region = lba / region_blocks(v);
    const auto fail = [&](store::StoreError e) {
        if (e == store::StoreError::io) {
            ++_stats.io_errors;
            v.store.reset();  // a failed replica is reopened by the next config
        }
    };
    // Runs of blocks to send: the whole range, or on a volume restored
    // from a source, the blocks of it no longer awaiting hydration.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> runs{{lba, blocks}};
    std::vector<std::byte> data(blocks * bs);
    std::vector<std::uint32_t> crcs(blocks);
    // The stored checksums, bad blocks too: the member's reads repair them.
    auto read = v.store->read(lba, data, crcs);
    const bool partial = !read && read.error() == store::StoreError::not_hydrated;
    if (partial) {
        runs.clear();
        for (std::uint64_t b = lba; b < lba + blocks; ++b) {
            auto u = v.store->unhydrated(b);
            if (!u) {
                fail(u.error());
                return 0;
            }
            if (*u) {
                continue;
            }
            if (!runs.empty() && runs.back().first + runs.back().second == b) {
                ++runs.back().second;
            } else {
                runs.emplace_back(b, 1);
            }
        }
    } else if (!read) {
        fail(read.error());
        return 0;
    }
    std::size_t sent = 0;
    for (const auto& [first, n] : runs) {
        const auto bytes = std::span{data}.subspan((first - lba) * bs, n * bs);
        const auto sums = std::span{crcs}.subspan(first - lba, n);
        if (partial) {
            if (auto r = v.store->read(first, bytes, sums); !r) {
                fail(r.error());
                return sent;
            }
        }
        const bool marker = last && sent + 1 == runs.size();
        proto::HoldHeader h;
        h.opcode = HoldOpcode::sync_data;
        h.flags = marker ? proto::hold_flags::last : std::uint16_t{0};
        h.request_id = v.next_request++;
        h.volume_id = v.config.volume_id;
        h.epoch = v.config.epoch;
        h.lba = first;
        h.blocks = static_cast<std::uint32_t>(n);
        const auto crc = crc_bytes(sums);
        // Stream positions start at 1 and the codec refuses 0, so a
        // primary that has taken no write yet (a volume never written,
        // moved or rebuilt while unattached) names the first position;
        // the member does not act on it. With 0 the encode failed, the
        // marker never left, and the joining member never got in sync.
        send_link(
            v, l,
            {.header = h,
             .payload = proto::SyncData{.seq = std::max(v.store->last_seq(), std::uint64_t{1}),
                                        .data = {.block_size = bs, .crcs = crc, .data = bytes}}});
        if (marker) {
            c.marker = h.request_id;
        } else {
            c.sent.emplace(h.request_id, region);
            c.tail = first;
        }
        const auto cost = static_cast<double>(n * bs);
        _copy_budget.take(cost);
        v.copy_budget.take(cost);
        ++_stats.copied;
        ++sent;
    }
    return sent;
}

// ---- failover --------------------------------------------------------------

auto HoldServer::lease_valid(const Volume& v, Clock::time_point now) const -> bool {
    return !_config.leases || now < v.lease_until;
}

auto HoldServer::start_reconcile(Volume& v, Clock::time_point now) -> void {
    Reconcile rec{.started = now,
                  .extents = {},
                  .base = v.store->last_seq(),
                  .commit = v.store->commit_seq()};
    for (const auto& i : v.store->intents()) {
        rec.extents.push_back({.seq = i.seq, .lba = i.lba, .blocks = i.blocks});
    }
    v.reconcile = std::move(rec);
    for (auto& [id, l] : v.links) {
        l.intents_answered = false;
        if (l.state == Link::State::open) {
            ask_intents(v, l);
        }
    }
}

auto HoldServer::ask_intents(Volume& v, Link& l) -> void {
    proto::HoldHeader h;
    h.opcode = HoldOpcode::intents;
    h.request_id = v.next_request++;
    h.volume_id = v.config.volume_id;
    h.epoch = v.config.epoch;
    l.intents_asked = h.request_id;
    send_link(v, l, {.header = h, .payload = {}});
}

auto HoldServer::finish_reconcile(Volume& v) -> void {
    if (!v.reconcile || !v.store) {
        return;
    }
    for (const auto& m : v.config.members) {
        if (m.server_id == _config.server_id) {
            continue;
        }
        const auto it = v.links.find(m.server_id);
        if (it == v.links.end() || !it->second.intents_answered) {
            return;
        }
    }
    auto rec = std::move(*v.reconcile);
    v.reconcile.reset();
    v.store->set_commit(rec.commit);
    v.committed = v.store->commit_seq();
    // Above every seq any replica holds: the highest uncommitted one is
    // in the INTENTS, the highest committed one is the commit point a
    // member reported. This server's own store may hold neither: a
    // replica that joined by copy alone, with no write forwarded while it
    // joined (a move during a lull), took the role at last_seq 0, numbered
    // its writes from 1, and the members acknowledged them as resends of
    // seqs they already held without writing them.
    v.seq_floor = std::max({v.seq_floor, rec.base, rec.commit});
    // The union of the extents, merged and cut to what one write carries.
    std::ranges::sort(rec.extents, {}, &proto::HoldIntent::lba);
    const std::uint32_t bs = v.config.block_size;
    const std::uint64_t most =
        std::min<std::uint64_t>(proto::max_hold_blocks, proto::max_hold_data_bytes / bs);
    std::vector<std::pair<std::uint64_t, std::uint64_t>> spans;  // [first, end)
    for (const auto& e : rec.extents) {
        const std::uint64_t end = std::min(e.lba + e.blocks, v.config.capacity_blocks);
        if (e.lba >= end) {
            continue;
        }
        if (!spans.empty() && e.lba <= spans.back().second) {
            spans.back().second = std::max(spans.back().second, end);
        } else {
            spans.emplace_back(e.lba, end);
        }
    }
    std::vector<Request> writes;
    for (const auto& [first, end] : spans) {
        for (std::uint64_t lba = first; lba < end; lba += most) {
            const auto blocks = static_cast<std::uint32_t>(std::min(most, end - lba));
            Request r;
            r.header.opcode = HoldOpcode::write;
            r.header.volume_id = v.config.volume_id;
            r.header.epoch = v.config.epoch;
            r.header.lba = lba;
            r.header.blocks = blocks;
            r.block_size = bs;
            r.data.resize(std::size_t{blocks} * bs);
            r.crcs.resize(blocks);
            if (auto bad = v.store->read(lba, r.data, r.crcs); !bad) {
                ++_stats.io_errors;
                v.store.reset();  // a failed replica is reopened by the next config
                return;
            }
            for (std::size_t b = 0; b < blocks; ++b) {
                r.crcs[b] = crc32c::of(std::span{r.data}.subspan(b * bs, bs));
            }
            writes.push_back(std::move(r));
        }
    }
    _stats.reconciled += writes.size();
    // Ahead of everything the initiators sent meanwhile.
    v.queue.insert(v.queue.begin(), std::make_move_iterator(writes.begin()),
                   std::make_move_iterator(writes.end()));
}

auto HoldServer::watch(Volume& v, Clock::time_point now) -> void {
    if (is_primary(v)) {
        for (const auto& [sid, l] : v.links) {
            if (std::ranges::contains(v.timeout_reported, sid)) {
                continue;
            }
            const bool write_late = !v.replicating.empty() && l.acked < v.replicating.front().seq &&
                                    now - v.replicating.front().at >= _config.member_timeout;
            const bool intents_late = v.reconcile && !l.intents_answered &&
                                      now - v.reconcile->started >= _config.member_timeout;
            if (write_late || intents_late) {
                report_timeout(v, proto::VolumeFaultKind::member_timeout, sid);
            }
        }
        return;
    }
    const auto* p = proto::primary_member(v.config);
    if (p != nullptr && v.store && p->server_id != _config.server_id && !v.primary_reported &&
        now - v.heard >= _config.primary_timeout) {
        report_timeout(v, proto::VolumeFaultKind::primary_timeout, p->server_id);
    }
}

auto HoldServer::report_timeout(Volume& v, proto::VolumeFaultKind kind, std::uint64_t suspect)
    -> void {
    if (kind == proto::VolumeFaultKind::member_timeout) {
        v.timeout_reported.push_back(suspect);
    } else {
        v.primary_reported = true;
    }
    _reports.emplace_back(proto::VolumeFault{.volume_id = v.config.volume_id,
                                             .epoch = v.config.epoch,
                                             .suspect = suspect,
                                             .kind = kind,
                                             .reporter = proto::FaultReporter::hold,
                                             .slot = 0});
}

auto HoldServer::take_reports(Clock::time_point now) -> std::vector<proto::ReportBody> {
    std::vector<proto::ReportBody> out;
    if (!_next_status || now >= *_next_status) {
        auto interval = _config.status_interval;
        proto::ReplicaStatus status;
        for (auto& [id, v] : _volumes) {
            const auto* me = find_member(v.config, _config.server_id);
            if (me == nullptr || !v.store) {
                continue;
            }
            const bool primary = is_primary(v);
            if (primary) {
                // This status is the lease request (design "Epochs, leases").
                if (!v.lease_asked) {
                    v.lease_asked = now;
                }
                interval = std::min(interval, std::chrono::milliseconds{v.config.lease_ms / 4});
            }
            const auto left =
                primary && now < v.lease_until
                    ? std::chrono::duration_cast<std::chrono::milliseconds>(v.lease_until - now)
                    : std::chrono::milliseconds{0};
            proto::ReplicaState state = proto::ReplicaState::in_sync;
            if (me->role == proto::ReplicaRole::joining &&
                (v.synced == 0 || !_sessions.contains(v.synced))) {
                state = proto::ReplicaState::joining;  // the copy is not complete
            }
            // Fill progress (task 23.2): what no longer awaits hydration,
            // so a restore is complete when it reaches total_bytes.
            const auto& m = v.store->meta();
            const std::uint64_t total = m.capacity_blocks * m.block_size;
            const std::uint64_t hydrated = total - (v.store->unhydrated_blocks() * m.block_size);
            status.entries.push_back(
                {.volume_id = id,
                 .epoch = v.config.epoch,
                 .replica_gen = me->replica_gen,
                 .slot = 0,
                 .role = me->role,
                 .state = state,
                 .last_seq = v.store->last_seq(),
                 .commit_seq = v.store->commit_seq(),
                 .synced_bytes = 0,
                 .total_bytes = total,
                 .hydrated_bytes = hydrated,
                 .lease_remaining_ms = static_cast<std::uint32_t>(left.count()),
                 .checksum_errors = v.checksum_errors,
                 .checksum_repairs = v.checksum_repairs,
                 .reads = 0,
                 .writes = 0,
                 .read_bytes = 0,
                 .write_bytes = 0,
                 .throttled_us = 0});
        }
        out.emplace_back(std::move(status));
        _next_status = now + std::max(interval, std::chrono::milliseconds{1});
    }
    for (auto& r : _reports) {
        out.push_back(std::move(r));
    }
    _reports.clear();
    return out;
}

auto HoldServer::grant_lease(std::uint64_t volume_id, std::uint64_t epoch, Clock::time_point now)
    -> void {
    _now = now;
    const auto it = _volumes.find(volume_id);
    if (it == _volumes.end()) {
        return;
    }
    Volume& v = it->second;
    if (epoch != v.config.epoch || !is_primary(v) || !v.lease_asked) {
        return;  // not for this role, or not asked since the last grant
    }
    // From when it asked: the controller counts from when it answered.
    v.lease_until =
        std::max(v.lease_until, *v.lease_asked + std::chrono::milliseconds{v.config.lease_ms});
    v.lease_asked.reset();
    unpark(v);  // reads held for the lease
}

auto HoldServer::has_lease(std::uint64_t volume_id, Clock::time_point now) const -> bool {
    const auto it = _volumes.find(volume_id);
    return it != _volumes.end() && is_primary(it->second) && lease_valid(it->second, now);
}

auto HoldServer::reconciling(std::uint64_t volume_id) const -> bool {
    const auto it = _volumes.find(volume_id);
    return it != _volumes.end() && it->second.reconcile.has_value();
}

// ---- scrubbing -------------------------------------------------------------

auto HoldServer::replica_on_disk(std::uint64_t volume_id, std::uint32_t replica_gen) const -> bool {
    return _files->exists(_config.data_dir / store::replica_dir_name(volume_id, replica_gen));
}

auto HoldServer::delete_replica(std::uint64_t volume_id, std::uint64_t op_id, std::uint64_t epoch,
                                std::uint32_t replica_gen, Clock::time_point now) -> void {
    _now = now;
    const auto answer = [&](proto::OpStatus status) {
        _reports.emplace_back(proto::OpOutcome{.volume_id = volume_id,
                                               .op_id = op_id,
                                               .epoch = epoch,
                                               .detail = 0,
                                               .kind = proto::VolumeOpKind::delete_replica,
                                               .status = status,
                                               .slot = 0});
    };
    if (const auto it = _volumes.find(volume_id); it != _volumes.end()) {
        const auto* me = find_member(it->second.config, _config.server_id);
        if (me != nullptr && me->replica_gen == replica_gen) {
            // Still a member as far as this server knows: it has not
            // applied the epoch without it yet.
            answer(proto::OpStatus::stale_epoch);
            return;
        }
        // Not this volume's live replica (apply_config dropped the store
        // when the member left), so nothing has it open.
        if (it->second.store && it->second.store->meta().replica_gen == replica_gen) {
            answer(proto::OpStatus::stale_epoch);
            return;
        }
    }
    const auto dir = _config.data_dir / store::replica_dir_name(volume_id, replica_gen);
    if (_files->exists(dir)) {
        if (!_files->remove_all(dir) || !_files->sync_dir(_config.data_dir)) {
            answer(proto::OpStatus::io_error);
            return;
        }
        ++_stats.deleted;
    }
    answer(proto::OpStatus::ok);
}

auto HoldServer::start_scrub(std::uint64_t volume_id, std::uint64_t op_id, std::uint64_t epoch,
                             std::uint32_t mib_per_s, Clock::time_point now) -> void {
    _now = now;
    const auto answer = [&](proto::OpStatus status) {
        _reports.emplace_back(proto::OpOutcome{.volume_id = volume_id,
                                               .op_id = op_id,
                                               .epoch = epoch,
                                               .detail = 0,
                                               .kind = proto::VolumeOpKind::scrub,
                                               .status = status,
                                               .slot = 0});
    };
    const auto it = _volumes.find(volume_id);
    if (it == _volumes.end()) {
        answer(proto::OpStatus::unknown_volume);
        return;
    }
    Volume& v = it->second;
    if (const auto done = std::ranges::find(v.scrubs_done, op_id, &proto::OpOutcome::op_id);
        done != v.scrubs_done.end()) {
        _reports.emplace_back(*done);  // a resend: the outcome went missing
        return;
    }
    if (v.scrub && v.scrub->op_id == op_id) {
        return;  // a resend while it runs
    }
    const auto* me = find_member(v.config, _config.server_id);
    if (me == nullptr || !v.store || me->role == proto::ReplicaRole::joining) {
        answer(proto::OpStatus::unknown_volume);  // nothing here worth scrubbing
        return;
    }
    if (epoch > v.config.epoch) {
        answer(proto::OpStatus::stale_epoch);  // this server is behind: resent later
        return;
    }
    if (v.scrub) {
        end_scrub(v, proto::OpStatus::timed_out);  // superseded
    }
    constexpr double mib = 1024.0 * 1024.0;
    constexpr std::uint32_t default_mib_per_s = 50;
    const double rate = mib * (mib_per_s == 0 ? default_mib_per_s : mib_per_s);
    v.scrub = Scrub{};
    v.scrub->op_id = op_id;
    v.scrub->epoch = epoch;
    v.scrub->replica_gen = me->replica_gen;
    v.scrub->budget = TokenBucket{rate, copy_depth(rate), now};
}

auto HoldServer::scrubbing(std::uint64_t volume_id) const -> bool {
    const auto it = _volumes.find(volume_id);
    return it != _volumes.end() && it->second.scrub.has_value();
}

auto HoldServer::end_scrub(Volume& v, proto::OpStatus status) -> void {
    auto& sc = *v.scrub;
    if (status == proto::OpStatus::ok && sc.unrepairable != 0) {
        status = proto::OpStatus::io_error;
    }
    const proto::OpOutcome o{.volume_id = v.config.volume_id,
                             .op_id = sc.op_id,
                             .epoch = sc.epoch,
                             .detail = sc.found,
                             .kind = proto::VolumeOpKind::scrub,
                             .status = status,
                             .slot = 0};
    _reports.emplace_back(o);
    if (sc.unrepairable != 0 && find_member(v.config, _config.server_id) != nullptr) {
        // This replica holds blocks no one can mend: the controller
        // replaces it (a secondary) or fails over (the primary).
        _reports.emplace_back(
            proto::VolumeFault{.volume_id = v.config.volume_id,
                               .epoch = v.config.epoch,
                               .suspect = _config.server_id,
                               .kind = proto::VolumeFaultKind::checksum_unrepairable,
                               .reporter = proto::FaultReporter::hold,
                               .slot = 0});
    }
    constexpr std::size_t remembered = 8;
    v.scrubs_done.push_back(o);
    if (v.scrubs_done.size() > remembered) {
        v.scrubs_done.pop_front();
    }
    v.scrub.reset();
}

auto HoldServer::pump_scrub(Volume& v, Clock::time_point now) -> void {
    if (!v.scrub) {
        return;
    }
    auto& sc = *v.scrub;
    const auto* me = find_member(v.config, _config.server_id);
    if (me == nullptr || me->replica_gen != sc.replica_gen ||
        me->role == proto::ReplicaRole::joining) {
        end_scrub(v, proto::OpStatus::unknown_volume);  // not the replica it was asked about
        return;
    }
    if (!v.store) {
        end_scrub(v, proto::OpStatus::io_error);  // the store failed
        return;
    }
    // Lowest priority, with copies: only what tenant requests leave.
    if (!v.queue.empty() || v.reconcile) {
        return;
    }
    const bool primary = is_primary(v);
    const std::uint64_t rb = region_blocks(v);
    const std::uint64_t cap = v.config.capacity_blocks;
    const std::uint64_t regions = (cap + rb - 1) / rb;
    constexpr std::size_t max_scan = 4096;  // regions looked at per pass, so run() stays short
    _scrub_budget.refill(now);
    sc.budget.refill(now);
    sc.blocked = false;
    std::size_t scanned = 0;
    while (!sc.walked && _scrub_budget.ready() && sc.budget.ready() && scanned++ < max_scan) {
        if (sc.next >= regions) {
            sc.walked = now;
            break;
        }
        const std::uint64_t lba = sc.next * rb;
        const std::uint64_t n = std::min(rb, cap - lba);
        auto w = v.store->written(lba, n);
        if (!w) {
            ++_stats.io_errors;
            v.store.reset();
            end_scrub(v, proto::OpStatus::io_error);
            return;
        }
        if (!*w) {
            ++sc.next;  // never written: nothing to verify
            continue;
        }
        proto::HoldHeader range;
        range.lba = lba;
        range.blocks = static_cast<std::uint32_t>(n);
        if (primary && std::ranges::any_of(v.replicating, [&](const Replicating& r) {
                return overlaps(r.request.header, range);
            })) {
            sc.blocked = true;  // read once the members hold the write (advance)
            break;
        }
        if (!scrub_range(v, lba, n)) {
            return;
        }
        const auto bytes = static_cast<double>(n * v.config.block_size);
        _scrub_budget.take(bytes);
        sc.budget.take(bytes);
        ++sc.next;
    }
    scrub_repair(v, now);
    if (!v.scrub || !sc.walked) {
        return;
    }
    if (sc.bad.empty() && sc.asks.empty() && sc.repairing == 0) {
        end_scrub(v, proto::OpStatus::ok);
        return;
    }
    if (now - *sc.walked >= _config.scrub_timeout) {
        sc.unrepairable += sc.bad.size() + sc.asks.size() + sc.repairing;
        _stats.unrepairable += sc.bad.size() + sc.asks.size() + sc.repairing;
        end_scrub(v, proto::OpStatus::io_error);
    }
}

auto HoldServer::scrub_range(Volume& v, std::uint64_t lba, std::uint64_t blocks) -> bool {
    auto& sc = *v.scrub;
    const std::uint32_t bs = v.config.block_size;
    std::vector<std::byte> data(blocks * bs);
    std::vector<std::uint32_t> crcs(blocks);
    auto bad = v.store->read(lba, data, crcs);
    if (!bad && bad.error() == store::StoreError::not_hydrated) {
        // Block by block, past those awaiting hydration (not ours to judge).
        bad.emplace();
        for (std::uint64_t b = lba; b < lba + blocks; ++b) {
            auto u = v.store->unhydrated(b);
            if (!u) {
                bad = std::unexpected(u.error());
                break;
            }
            if (*u) {
                continue;
            }
            auto one = v.store->read(b, std::span{data}.first(bs), std::span{crcs}.first(1));
            if (!one) {
                bad = std::unexpected(one.error());
                break;
            }
            bad->insert(bad->end(), one->begin(), one->end());
        }
    }
    if (!bad) {
        if (bad.error() == store::StoreError::io) {
            ++_stats.io_errors;
        }
        v.store.reset();  // a failed replica is reopened by the next config
        end_scrub(v, proto::OpStatus::io_error);
        return false;
    }
    _stats.scrubbed += blocks;
    for (const auto b : *bad) {
        if (sc.bad.contains(b) || std::ranges::contains(std::views::values(sc.asks), b)) {
            continue;
        }
        sc.bad.insert(b);
        ++sc.found;
        ++_stats.checksum;
        ++v.checksum_errors;
    }
    return true;
}

auto HoldServer::scrub_repair(Volume& v, Clock::time_point now) -> void {
    auto& sc = *v.scrub;
    if (sc.bad.empty() || now < sc.ask_at) {
        return;
    }
    if (!is_primary(v)) {
        scrub_ask(v, now);
        return;
    }
    if (v.links.empty()) {
        // The only replica: no good copy anywhere.
        sc.unrepairable += sc.bad.size();
        _stats.unrepairable += sc.bad.size();
        sc.bad.clear();
        return;
    }
    for (auto it = sc.bad.begin(); it != sc.bad.end() && sc.repairing < _config.scrub_asks;) {
        proto::HoldHeader h;
        h.opcode = HoldOpcode::read;
        h.volume_id = v.config.volume_id;
        h.epoch = v.config.epoch;
        h.lba = *it;
        h.blocks = 1;
        if (std::ranges::any_of(v.replicating, [&](const Replicating& r) {
                return overlaps(r.request.header, h);
            })) {
            // A member may not hold that write yet: its copy could be older.
            sc.ask_at = now + _config.scrub_retry;
            ++it;
            continue;
        }
        Request r{.session = 0,
                  .header = h,
                  .data = {},
                  .crcs = {},
                  .block_size = v.config.block_size,
                  .seq = 0,
                  .commit_seq = 0,
                  .member = false,
                  .scrub = true};
        if (!start_repair(v, r, {*it})) {
            sc.ask_at = now + _config.scrub_retry;  // no member to ask yet
            return;
        }
        ++sc.repairing;
        it = sc.bad.erase(it);
    }
}

auto HoldServer::scrub_ask(Volume& v, Clock::time_point now) -> void {
    auto& sc = *v.scrub;
    const auto* p = proto::primary_member(v.config);
    const auto sit = _sessions.find(v.from_primary);
    if (p == nullptr || sit == _sessions.end() || !sit->second.open ||
        sit->second.peer != p->server_id || sit->second.generation != p->replica_gen) {
        sc.ask_at = now + _config.scrub_retry;  // no session from this epoch's primary yet
        return;
    }
    const SessionId id = sit->first;
    if (sc.asked_on != id) {
        sc.bad.insert(std::views::values(sc.asks).begin(), std::views::values(sc.asks).end());
        sc.asks.clear();
        sc.asked_on = id;
    }
    while (sc.asks.size() < _config.scrub_asks && !sc.bad.empty()) {
        const std::uint64_t lba = *sc.bad.begin();
        sc.bad.erase(sc.bad.begin());
        proto::HoldHeader h;
        h.opcode = HoldOpcode::read;
        h.request_id = v.next_request++;
        h.volume_id = v.config.volume_id;
        h.epoch = v.config.epoch;
        h.lba = lba;
        h.blocks = 1;
        sc.asks.emplace(h.request_id, lba);
        if (auto frame = proto::encode_hold_frame({.header = h, .payload = {}}); frame) {
            _sink->send(id, std::move(*frame));
        }
    }
}

auto HoldServer::on_fill(Volume& v, const Session& s, SessionId id, const proto::HoldFrame& f)
    -> void {
    if (!v.scrub) {
        return;
    }
    auto& sc = *v.scrub;
    const auto ask = sc.asks.find(f.header.request_id);
    if (ask == sc.asks.end() || sc.asked_on != id) {
        return;
    }
    const std::uint64_t lba = ask->second;
    sc.asks.erase(ask);
    // Only the primary of this epoch, on its newest session: a copy from
    // anywhere else may be older than what this replica holds.
    const auto* p = proto::primary_member(v.config);
    const bool current = p != nullptr && p->server_id == s.peer && p->replica_gen == s.generation &&
                         id == v.from_primary && f.header.epoch == v.config.epoch && v.store;
    const auto status = f.header.status;
    const bool final = f.header.opcode == HoldOpcode::read &&
                       (status == HoldStatus::ok || status == HoldStatus::checksum ||
                        status == HoldStatus::io_error || status == HoldStatus::not_hydrated ||
                        status == HoldStatus::range || status == HoldStatus::bad_request);
    if (!current || !final) {
        sc.bad.insert(lba);  // asked again
        sc.ask_at = _now + _config.scrub_retry;
        return;
    }
    const std::uint32_t bs = v.config.block_size;
    const auto* d = status == HoldStatus::ok ? std::get_if<proto::BlockData>(&f.payload) : nullptr;
    bool good = d != nullptr && f.header.lba == lba && f.header.blocks == 1 &&
                d->block_size == bs && d->data.size() == bs;
    if (good) {
        const auto crc = proto::block_crc(*d, 0);
        good = crc32c::of(d->data) == crc ||
               (crc == 0 && v.store->past_source(lba) && all_zero(d->data));
        if (good) {
            if (auto r = v.store->repair(lba, d->data, crc); !r) {
                good = false;
                if (r.error() == store::StoreError::io) {
                    ++_stats.io_errors;
                    v.store.reset();  // run() ends the scrub
                }
            }
        }
    }
    if (!good) {
        ++sc.unrepairable;
        ++_stats.unrepairable;
        return;
    }
    ++_stats.repaired;
    ++v.checksum_repairs;
}

auto HoldServer::member_read(Session& s, SessionId id, const proto::HoldFrame& f) -> void {
    const auto vit = _volumes.find(s.volume_id);
    if (vit == _volumes.end()) {
        return;
    }
    Volume& v = vit->second;
    const auto lit = v.links.find(s.peer);
    if (lit == v.links.end() || lit->second.session != id ||
        lit->second.state != Link::State::open) {
        return;
    }
    ++_stats.requests;
    const auto verdict = check(s, f.header);
    if (verdict.status != HoldStatus::ok) {
        respond(id, f.header, verdict.status);
        return;
    }
    if (v.queue.size() >= _config.max_queue) {
        ++_stats.throttled;
        respond(id, f.header, HoldStatus::throttled);
        return;
    }
    // Served in order with the tenant's requests, held back like a read.
    v.queue.push_back(Request{.session = id,
                              .header = f.header,
                              .data = {},
                              .crcs = {},
                              .block_size = v.config.block_size,
                              .seq = 0,
                              .commit_seq = 0,
                              .member = true,
                              .scrub = false});
}

auto HoldServer::scrub_due(const Volume& v) const -> std::optional<Clock::time_point> {
    if (!v.scrub || !v.store || !v.queue.empty() || v.reconcile) {
        // Gone, or after the tenant's requests (whose run() comes first).
        return v.scrub && (!v.store || find_member(v.config, _config.server_id) == nullptr)
                   ? std::optional{_now}
                   : std::nullopt;
    }
    const auto& sc = *v.scrub;
    std::optional<Clock::time_point> t;
    const auto at = [&](Clock::time_point x) { t = t ? std::min(*t, x) : x; };
    if (!sc.walked && !sc.blocked) {
        at(_now + std::max(_scrub_budget.wait(), sc.budget.wait()));
    }
    const bool room =
        is_primary(v) ? sc.repairing < _config.scrub_asks : sc.asks.size() < _config.scrub_asks;
    if (!sc.bad.empty() && room) {
        at(sc.ask_at);
    }
    if (sc.walked) {
        at(sc.bad.empty() && sc.asks.empty() && sc.repairing == 0
               ? _now
               : *sc.walked + _config.scrub_timeout);
    }
    return t;
}

// ---- responses -------------------------------------------------------------

auto HoldServer::respond(SessionId id, const proto::HoldHeader& req, HoldStatus status,
                         proto::HoldPayload payload) -> void {
    if (id == 0) {
        return;  // the server's own request
    }
    proto::HoldHeader h = req;
    h.flags = proto::hold_flags::response;
    h.status = status;
    h.payload_len = 0;
    if (const auto it = _volumes.find(req.volume_id); it != _volumes.end()) {
        h.epoch = it->second.config.epoch;
    }
    switch (req.opcode) {
        case HoldOpcode::hello:
            h.opcode = HoldOpcode::hello_ok;
            break;
        case HoldOpcode::repl_write:
            h.opcode = HoldOpcode::repl_ack;
            if (std::holds_alternative<std::monostate>(payload)) {
                payload = proto::ReplAck{.seq = req.request_id};  // the primary's seq
            }
            break;
        default:
            break;
    }
    if (!proto::is_block_opcode(h.opcode)) {
        h.blocks = 0;
        h.lba = 0;
    }
    if (status != HoldStatus::ok) {
        ++_stats.refused;
    }
    auto frame = proto::encode_hold_frame({.header = h, .payload = std::move(payload)});
    if (frame) {
        _sink->send(id, std::move(*frame));
    }
}

auto HoldServer::refuse(SessionId id, const proto::HoldHeader& req, Verdict v) -> void {
    if (id == 0) {
        return;
    }
    if (!v.redirect || req.opcode == HoldOpcode::repl_write) {
        respond(id, req, v.status);
        return;
    }
    proto::HoldHeader h = req;
    h.opcode = HoldOpcode::redirect;
    h.blocks = 0;
    h.lba = 0;
    proto::HoldRedirect r;
    if (const auto it = _volumes.find(req.volume_id); it != _volumes.end()) {
        if (const auto* p = proto::primary_member(it->second.config); p != nullptr) {
            r.primary_server = p->server_id;
        }
        r.primary_epoch = it->second.config.epoch;
    }
    h.flags = proto::hold_flags::response;
    h.status = v.status;
    h.epoch = r.primary_epoch != 0 ? r.primary_epoch : req.epoch;
    h.payload_len = 0;
    ++_stats.refused;
    auto frame = proto::encode_hold_frame({.header = h, .payload = r});
    if (frame) {
        _sink->send(id, std::move(*frame));
    }
}

}  // namespace ak::hold
