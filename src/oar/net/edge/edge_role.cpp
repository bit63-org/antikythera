// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/edge_role.hpp"

#include <algorithm>
#include <format>
#include <limits>
#include <random>
#include <utility>

#include "proto/edge_group.hpp"
#include "proto/edge_mapping.hpp"

namespace ak::oar::net::edge {

namespace {

namespace oar = helm::oar;

// Largest inner frame the edge forwards: a jumbo guest frame with room
// for the Ethernet header.
constexpr std::size_t frame_buffer_size = 16384;

auto random_epoch() -> std::uint64_t {
    std::random_device rd;
    std::uint64_t e = 0;
    while (e == 0) {
        e = (std::uint64_t{rd()} << 32U) | rd();
    }
    return e;
}

auto all_zero(std::span<const std::byte> b) -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

}  // namespace

EdgeRole::EdgeRole(EdgeRoleConfig config, MapVerifier verifier)
    : _config{std::move(config)},
      _verifier{std::move(verifier)},
      _mappings{_config.vtep},
      _table{_config.edge.capacity},
      _frame(frame_buffer_size),
      _bulk{_counters, BulkChannel::Hooks{.deliver =
                                              [this](const FetchResult& r) {
                                                  // Taken as if helm had sent it in chunks.
                                                  static_cast<void>(edge_mapping(r.frame));
                                                  return true;
                                              },
                                          .superseded =
                                              [this](const proto::FrameNotice& n) {
                                                  return _table.accepted_sequence() >=
                                                         n.sequence_or_version;
                                              },
                                          .started = {},
                                          .clock = _config.clock}} {}

EdgeRole::~EdgeRole() = default;

auto EdgeRole::create(EdgeRoleConfig config, MapVerifier verifier, DatagramSender& sender,
                      OutsidePort& port, PeerObserver* observer)
    -> std::expected<std::unique_ptr<EdgeRole>, std::string> {
    if (!verifier) {
        return std::unexpected("no frame verifier");
    }
    if (config.server_id == 0) {
        return std::unexpected("server ID must be non-zero");
    }
    if (all_zero(config.vtep)) {
        return std::unexpected("VTEP address must be set");
    }
    if (config.mtu.guest_mtu < min_mtu || config.mtu.max_geneve_payload == 0) {
        return std::unexpected("MTU plan not set (plan_mtu)");
    }
    if (config.tunnel && config.mtu.tunnel_overhead < wireguard_overhead) {
        return std::unexpected(
            std::format("MTU plan reserves {} bytes for the tunnel, WireGuard needs {}",
                        config.mtu.tunnel_overhead, wireguard_overhead));
    }
    if (config.edge.interface.empty()) {
        return std::unexpected("no edge configuration");
    }
    if (!config.clock) {
        config.clock = [] { return EdgeRoleConfig::Clock::now(); };
    }
    if (config.epoch == 0) {
        config.epoch = random_epoch();
    }
    config.vtep_config.max_payload = config.mtu.max_geneve_payload;

    std::unique_ptr<EdgeRole> role{new EdgeRole{std::move(config), std::move(verifier)}};
    auto& c = role->_config;
    DatagramSender* underlay = &sender;
    if (c.tunnel) {
        auto tc = *c.tunnel;
        tc.peer_port = c.vtep_config.peer_port;
        role->_credentials =
            std::make_unique<CredentialStore>(CredentialConfig{.server_id = c.server_id,
                                                               .vtep = c.vtep,
                                                               .skew = std::chrono::minutes{5},
                                                               .wall_clock = tc.wall_clock},
                                              role->_verifier);
        auto tunnel = Tunnel::create(sender, std::move(tc));
        if (!tunnel) {
            return std::unexpected(std::format("tunnel: {}", to_string(tunnel.error())));
        }
        role->_tunnel = std::move(*tunnel);
        role->_tunnel->set_credentials(role->_credentials.get());
        role->_peer_set =
            std::make_unique<TunnelPeerSet>(*role->_tunnel, c.server_id, c.vtep, role->_verifier);
        underlay = role->_tunnel.get();
    }
    auto vtep = Vtep::create(role->_mappings, *underlay, observer, c.vtep_config);
    if (!vtep) {
        return std::unexpected(std::format("vtep: {}", to_string(vtep.error())));
    }
    role->_vtep = std::move(*vtep);

    EdgeRole* self = role.get();
    role->_link = std::make_unique<OutsideLink>(
        port, outside_link_config(c.edge, c.outside_mac, c.vtep),
        [self](const EdgeAddress& a) { return self->_table.state().address(a) != nullptr; },
        [self] {
            std::vector<EdgeAddress> out;
            for (const auto& e : self->_table.state().entries()) {
                if (e.kind == proto::EdgeEntryKind::address) {
                    out.push_back({.family = e.family, .address = e.public_address});
                }
            }
            return out;
        },
        c.clock());
    EdgeForwarderConfig fc{.outside4 = c.edge.outside4,
                           .outside6 = c.edge.outside6,
                           .outside_mac = c.outside_mac,
                           .next_hop_mac = {},  // the OutsideLink fills it per frame
                           .gateway_mac = c.edge.gateway_mac,
                           .outside_mtu = c.edge.mtu,
                           .inner_mtu = c.mtu.guest_mtu,
                           .bogons4 = c.edge.bogons4,
                           .bogons6 = c.edge.bogons6,
                           .inbound_per_address = c.edge.inbound};
    role->_forwarder =
        std::make_unique<EdgeForwarder>(role->_table, *role->_vtep, *role->_link, std::move(fc));
    role->_started = c.clock();
    role->refresh_peers();
    return role;
}

// ---- helm requests --------------------------------------------------------

auto EdgeRole::function_inventory() -> std::expected<oar::Inventory, oar::Status> {
    return oar::Inventory{.role = oar::Role::edge, .vtep = _config.vtep, .functions = {}};
}

auto EdgeRole::prepare_function(const oar::PrepareFunction& /*request*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto EdgeRole::clean_function(const oar::CleanFunction& /*request*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto EdgeRole::deliver_key(const oar::DeliverKey& /*request*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto EdgeRole::drop_key(const oar::DropKey& /*request*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto EdgeRole::map_update(std::span<const std::byte> /*frame*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto EdgeRole::health() -> std::expected<oar::Health, oar::Status> {
    const auto up = std::chrono::duration_cast<std::chrono::seconds>(_config.clock() - _started);
    const auto secs = static_cast<std::uint64_t>(std::max<std::int64_t>(0, up.count()));
    std::uint16_t faults = 0;
    if (std::ranges::any_of(_vtep->peers(),
                            [](const PeerStatus& p) { return p.state == PeerState::down; })) {
        faults |= net_fault_peer_down;
    }
    if (_tunnel && !_tunnel->public_key()) {
        faults |= net_fault_no_tunnel_key;
    }
    if (!_link->next_hop_resolved()) {
        faults |= edge_fault_no_next_hop;
    }
    return oar::Health{.state = faults != 0 ? oar::HealthState::degraded : oar::HealthState::ok,
                       .fault_code = faults,
                       .uptime_seconds = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                           secs, std::numeric_limits<std::uint32_t>::max()))};
}

auto EdgeRole::set_tunnel_key(const oar::SetTunnelKey& request) -> oar::Status {
    if (!_tunnel) {
        return oar::Status::unsupported;
    }
    const auto done = request.grace_seconds != 0
                          ? _tunnel->rotate_private_key(request.private_key,
                                                        std::chrono::seconds{request.grace_seconds})
                          : _tunnel->set_private_key(request.private_key);
    if (!done) {
        ++_counters.tunnel_keys_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto EdgeRole::set_tunnel_peer(const oar::SetTunnelPeer& request) -> oar::Status {
    if (!_tunnel) {
        return oar::Status::unsupported;
    }
    if (request.vtep == _config.vtep) {
        return oar::Status::bad_request;
    }
    if (!_tunnel->set_peer(request.vtep, request.public_key, request.psk)) {
        ++_counters.tunnel_keys_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto EdgeRole::remove_tunnel_peer(const oar::RemoveTunnelPeer& request) -> oar::Status {
    if (!_tunnel) {
        return oar::Status::unsupported;
    }
    return _tunnel->remove_peer(request.vtep) ? oar::Status::ok : oar::Status::failed;
}

auto EdgeRole::tunnel_peers(std::span<const std::byte> frame) -> oar::Status {
    if (!_peer_set) {
        return oar::Status::unsupported;
    }
    const auto r = _peer_set->apply(frame);
    if (accepted(r)) {
        refresh_peers();
        return oar::Status::ok;
    }
    return r == PeersResult::unsupported ? oar::Status::unsupported : oar::Status::failed;
}

auto EdgeRole::vtep_credential(std::span<const std::byte> frame) -> oar::Status {
    if (!_credentials) {
        return oar::Status::unsupported;
    }
    const auto key = _tunnel->public_key();
    if (!key || !accepted(_credentials->install_own(frame, *key))) {
        ++_counters.credentials_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto EdgeRole::credential_revocations(std::span<const std::byte> frame) -> oar::Status {
    if (!_credentials) {
        return oar::Status::unsupported;
    }
    if (!accepted(_credentials->install_revocations(frame))) {
        ++_counters.credentials_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto EdgeRole::edge_group(std::span<const std::byte> frame) -> oar::Status {
    auto g = proto::decode_edge_group(frame);
    if (!g) {
        ++_counters.group_undecodable;
        return oar::Status::failed;
    }
    if (!_verifier(proto::edge_group_signed_bytes(frame), g->signature, g->key_id)) {
        ++_counters.group_bad_signature;
        return oar::Status::failed;
    }
    std::vector<Ipv6Address> roles;
    roles.reserve(g->roles.size());
    for (const auto& r : g->roles) {
        roles.push_back(r.vtep);
    }
    if ((g->flags & proto::edge_group_flag_peer) != 0) {
        auto it = _peer_groups.find(g->group_id);
        if (it != _peer_groups.end() && g->group_version <= it->second.version) {
            ++_counters.group_redelivered;
            return oar::Status::ok;
        }
        if (it == _peer_groups.end() && _peer_groups.size() >= max_peer_groups) {
            ++_counters.peer_groups_refused;
            return oar::Status::failed;
        }
        _peer_groups[g->group_id] = {.version = g->group_version, .roles = std::move(roles)};
        ++_counters.peer_groups_applied;
    } else {
        if (_group && _group->first == g->group_id && g->group_version <= _group->second) {
            ++_counters.group_redelivered;
            return oar::Status::ok;
        }
        _group = std::pair{g->group_id, g->group_version};
        _group_id = g->has_role(_config.vtep) ? std::optional{g->group_id} : std::nullopt;
        _group_roles = _group_id ? std::move(roles) : std::vector<Ipv6Address>{};
        ++_counters.group_applied;
    }
    refresh_peers();
    refresh_transit();
    return oar::Status::ok;
}

auto EdgeRole::edge_mapping(std::span<const std::byte> frame) -> oar::Status {
    auto m = proto::decode_edge_mapping(frame);
    if (!m) {
        ++_counters.mapping_undecodable;
        return oar::Status::failed;
    }
    if (m->server_id != _config.server_id) {
        ++_counters.mapping_wrong_server;
        return oar::Status::failed;
    }
    if (!_verifier(proto::edge_mapping_signed_bytes(frame), m->signature, m->key_id)) {
        ++_counters.mapping_bad_signature;
        return oar::Status::failed;
    }
    // Only this role's group's slice (Requirement 8.3), or the regional
    // table every group may hold.
    if (m->edge_group_id != 0 && m->edge_group_id != _group_id) {
        ++_counters.mapping_wrong_group;
        return oar::Status::failed;
    }
    if (!_table.submit(*m)) {
        ++_counters.mapping_refused;
        return oar::Status::failed;
    }
    ++_counters.mapping_submitted;
    if (!_bulk.pending().empty()) {
        _bulk.prune();  // a frame sent inline may stand in for a notice
    }
    return oar::Status::ok;
}

auto EdgeRole::frame_notice(std::span<const std::byte> notice) -> oar::Status {
    const auto n = proto::decode_frame_notice(notice);
    if (!n) {
        ++_counters.frame_notices_refused;
        return oar::Status::bad_request;
    }
    if (n->kind != proto::FrameKind::edge_mapping) {
        ++_counters.frame_notices_refused;
        return oar::Status::unsupported;  // an edge role holds no other kind
    }
    ++_counters.frame_notices;
    _bulk.route(*n);
    return oar::Status::ok;
}

auto EdgeRole::set_bulk_channel(BulkFetchConfig config) -> void {
    if (!config.verify) {
        config.verify = bulk_verify();
    }
    _bulk.set_config(std::move(config));
}

auto EdgeRole::bulk_verify() const
    -> std::function<bool(proto::FrameKind, std::span<const std::byte>)> {
    return [server = _config.server_id](proto::FrameKind kind, std::span<const std::byte> frame) {
        if (kind != proto::FrameKind::edge_mapping) {
            return false;
        }
        const auto m = proto::decode_edge_mapping(frame);
        return m && m->server_id == server;
    };
}

auto EdgeRole::stream_status(std::uint32_t cursor)
    -> std::expected<oar::StreamStatusPage, oar::Status> {
    return _stream_status.page(cursor, [this] {
        const auto clamp = [](std::size_t v) {
            return static_cast<std::uint32_t>(
                std::min<std::size_t>(v, std::numeric_limits<std::uint32_t>::max()));
        };
        oar::StreamStatusPager::Snapshot out;
        auto& r = out.role;
        _bulk.prune();
        r.bulk_up = _bulk.up();
        if (_tunnel) {
            const auto& cache = _tunnel->credential_cache();
            std::size_t certified = 0;
            for (const auto& p : _tunnel->peers()) {
                certified += p.certified ? 1 : 0;
            }
            r.certified_peers = {.use = clamp(certified), .budget = clamp(cache.capacity())};
            r.credentials = {.use = clamp(cache.size()), .budget = clamp(cache.capacity())};
        }
        r.pending_notices = clamp(_bulk.pending().size());
        r.refused = _counters.mapping_undecodable + _counters.mapping_wrong_server +
                    _counters.mapping_bad_signature + _counters.mapping_wrong_group +
                    _counters.mapping_refused;
        r.bulk_fallbacks = _counters.bulk_fallbacks;
        if (const auto* worker = _bulk.worker(); worker != nullptr) {
            const auto bc = worker->counters();
            r.bulk_bytes = bc.bytes;
            r.bulk_fetch_ms = bc.fetch_ms;
            for (const auto f : bc.failures) {
                r.bulk_failures += f;
            }
        }
        return out;  // no VNIs: an edge role holds no VPC streams
    });
}

auto EdgeRole::cert_request() -> std::expected<oar::CertAnswer, oar::Status> {
    if (_enrollment == nullptr) {
        return std::unexpected(oar::Status::unsupported);
    }
    return _enrollment->answer();
}

auto EdgeRole::role_certificate(std::span<const std::byte> chain) -> oar::Status {
    return _enrollment == nullptr ? oar::Status::unsupported : _enrollment->install(chain);
}

auto EdgeRole::edge_status() -> std::expected<oar::EdgeStatus, oar::Status> {
    const auto clamp = [](std::size_t v) {
        return static_cast<std::uint32_t>(
            std::min<std::size_t>(v, std::numeric_limits<std::uint32_t>::max()));
    };
    return oar::EdgeStatus{.epoch = _config.epoch,
                           .snapshot_id = _table.snapshot_id(),
                           .applied_sequence = _table.applied_sequence(),
                           .entries = clamp(_table.entries()),
                           .capacity = clamp(_table.capacity()),
                           .gap = _table.gap(),
                           .overflow = _table.overflow()};
}

auto EdgeRole::usage_snapshot() -> oar::EdgeUsagePager::Snapshot {
    oar::EdgeUsagePager::Snapshot out;
    out.reserve(_forwarder->meters().size());
    for (const auto& [address, m] : _forwarder->meters()) {
        proto::EdgeUsageEntry e{.family = address.family,
                                .address = address.address,
                                .packets_out = m.packets_out,
                                .bytes_out = m.bytes_out,
                                .packets_in = m.packets_in,
                                .bytes_in = m.bytes_in,
                                .drops_rate = m.drops_rate,
                                .drops_ttl = m.drops_ttl,
                                .drops_too_big = m.drops_too_big,
                                .drops_no_block = m.drops_no_block};
        // Meters are keyed by table addresses, which the controller signed
        // unicast; keep the page encodable whatever happens.
        const proto::EdgeUsage probe{.slot = 0, .epoch = 1, .entries = {e}};
        if (proto::detail::check_body(probe)) {
            out.push_back(e);
        }
    }
    return out;
}

auto EdgeRole::edge_usage(std::uint32_t cursor) -> std::expected<oar::EdgeUsagePage, oar::Status> {
    return _usage.page(cursor, [this] { return usage_snapshot(); });
}

// ---- data path ------------------------------------------------------------

auto EdgeRole::deliver(std::span<const std::byte> payload, const Ipv6Address& src,
                       VtepClock::time_point now) -> bool {
    auto packet = _vtep->receive(payload, src, now);
    if (!packet || (!packet->nics && !packet->transit)) {
        return false;
    }
    if (packet->inner.size() > _frame.size()) {
        ++_counters.host_frame_too_big;
        return false;
    }
    std::ranges::copy(packet->inner, _frame.begin());
    if (packet->transit) {
        // Only an edge role of a group this role knows forwards to it.
        if (!group_role(src)) {
            ++_counters.transit_refused;
            return false;
        }
        _forwarder->from_transit(std::span{_frame}.first(packet->inner.size()), *packet->transit,
                                 now);
        return true;
    }
    const HostFrame in{.peer = src,
                       .peer_is_edge = (_peer_set && _peer_set->is_edge(src)) || group_role(src),
                       .vni = packet->vni,
                       .nics = *packet->nics,
                       .frame = std::span{_frame}.first(packet->inner.size())};
    ++_counters.host_frames;
    _forwarder->from_host(in, now);
    return true;
}

auto EdgeRole::receive(std::span<const std::byte> datagram, const Ipv6Address& outer_src,
                       VtepClock::time_point now) -> bool {
    if (_tunnel) {
        auto opened = _tunnel->receive(datagram, outer_src);
        if (!opened) {
            return false;
        }
        return deliver(opened->payload, opened->peer, now);
    }
    return deliver(datagram, outer_src, now);
}

auto EdgeRole::pump(DatagramEndpoint& endpoint, std::span<std::byte> buffer, std::size_t budget,
                    VtepClock::time_point now) -> std::size_t {
    std::size_t read = 0;
    while (read < budget) {
        auto d = endpoint.receive(buffer);
        if (!d) {
            break;
        }
        ++read;
        if (!d->truncated) {
            static_cast<void>(receive(buffer.first(d->size), d->source, now));
        }
    }
    return read;
}

auto EdgeRole::outside(std::span<std::byte> frame, VtepClock::time_point now) -> void {
    if (_link->receive(frame, now)) {
        return;
    }
    _forwarder->from_outside(frame, now);
}

auto EdgeRole::poll() -> std::size_t {
    _bulk.poll();
    return _table.poll();
}

auto EdgeRole::refresh_peers() -> void {
    std::vector<Ipv6Address> peers = _peer_set ? _peer_set->peers() : std::vector<Ipv6Address>{};
    peers.insert(peers.end(), _config.edge.lan_edges.begin(), _config.edge.lan_edges.end());
    // Other groups' roles are kept alive too, so forward mode sends only to
    // live ones.
    for (const auto& [id, g] : _peer_groups) {
        peers.insert(peers.end(), g.roles.begin(), g.roles.end());
    }
    std::erase(peers, _config.vtep);
    std::ranges::sort(peers);
    const auto dup = std::ranges::unique(peers);
    peers.erase(dup.begin(), dup.end());
    _vtep->set_extra_peers(std::move(peers));
}

auto EdgeRole::group_role(const Ipv6Address& vtep) const -> bool {
    if (std::ranges::binary_search(_group_roles, vtep)) {
        return true;
    }
    return std::ranges::any_of(_peer_groups, [&](const auto& kv) {
        return std::ranges::binary_search(kv.second.roles, vtep);
    });
}

auto EdgeRole::refresh_transit() -> void {
    // A role is live unless its tunnel reports it down: a pending one
    // counts, as hosts count pending edges healthy.
    const auto peers = _vtep->peers();  // sorted by address
    std::unordered_map<std::uint32_t, std::vector<Ipv6Address>> live;
    for (const auto& [id, g] : _peer_groups) {
        auto& out = live[id];
        for (const auto& r : g.roles) {
            const auto it = std::ranges::lower_bound(peers, r, {}, &PeerStatus::vtep);
            if (it == peers.end() || it->vtep != r || it->state != PeerState::down) {
                out.push_back(r);
            }
        }
    }
    _forwarder->set_transit_groups(_group_id.value_or(0), std::move(live));
}

auto EdgeRole::tick(VtepClock::time_point now) -> VtepClock::time_point {
    auto next = _vtep->tick(now);
    if (_tunnel) {
        next = std::min(next, _tunnel->tick());
    }
    _link->tick(now);
    // The live LAN edges: every one not reported down. A pending one (just
    // configured, or this role just started) counts, as the host roles
    // count pending edges healthy: a starting edge that claimed every
    // address until it heard from the others would answer ARP for
    // addresses another edge owns, and when that edge later died nobody
    // would announce them (the owner never changed), leaving the LAN's
    // caches on the dead edge until they aged out.
    std::vector<Ipv6Address> live;
    for (const auto& p : _vtep->peers()) {
        if (p.state != PeerState::down &&
            std::ranges::binary_search(_config.edge.lan_edges, p.vtep)) {
            live.push_back(p.vtep);
        }
    }
    _link->set_lan_edges(std::move(live), now);
    refresh_transit();
    _bulk.probe(now);
    // The neighbor timers want a look at least every second.
    return std::min(next, now + std::chrono::seconds{1});
}

}  // namespace ak::oar::net::edge
