// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeRole: the network role in edge mode, as helm sees it over the
// sideband (.kiro/specs/vpc-internet-gateways/ design "The edge role" and
// "helm on an edge server", task 6). `ak-oar-net --edge CONFIG` runs it.
//
// It reuses the host role's underlay (UdpEndpoint, the WireGuard Tunnel,
// TunnelPeerSet, CredentialStore and the Vtep) and puts the edge's own
// parts behind it: the EdgeTable, the EdgeForwarder, and the OutsideLink
// in front of the outside port. helm drives it with OarLink:
//
//   function_inventory  role edge, this VTEP, no functions
//   set_tunnel_key,     the WireGuard keys and the controller's signed
//   tunnel_peers, ...   peers, exactly as for a host role; every peer the
//                       frame installs (hosts and the other edges) becomes
//                       a Vtep peer, so each side sees the other's
//                       keepalives and a lost edge leaves the hosts' edge
//                       sets within the liveness timeout
//   edge_mapping        decode the controller's EdgeMapping frame, check
//                       that it names this server and that its signature
//                       verifies, then submit it to the EdgeTable; held
//                       and dropped deltas answer ok (edge_status's gap
//                       flag tells helm to ask for a snapshot)
//   edge_status         the table's snapshot, applied sequence, entries,
//                       capacity, gap and overflow, under this run's epoch
//   edge_usage          pages of the forwarder's per-address meters
//                       (helm::oar::EdgeUsagePager), cumulative since the
//                       epoch
//   frame_notice        an edge_mapping frame to fetch over the bulk
//                       channel (fleet-scale-networking task 19): fetched,
//                       then taken exactly as edge_mapping takes one sent
//                       inline; kept for OarLink delivery while the
//                       channel is down; other kinds answer unsupported
//   cert_request,       the bulk channel's role certificate, as a host
//   role_certificate    role enrolls for one (role kind edge)
//   stream_status       the bulk channel's state (the role block only: an
//                       edge role holds no VPC streams), so the controller
//                       knows when to announce frames rather than send them
//   health              degraded with net_fault_peer_down,
//                       net_fault_no_tunnel_key, or edge_fault_no_next_hop
//                       while the upstream next hop has no MAC
//
// Every other request (functions, keys, maps, groups, volumes) answers
// unsupported.
//
// The data path: receive()/pump() take underlay datagrams through the
// tunnel and the Vtep to EdgeForwarder::from_host(); outside() takes
// frames from the outside port, lets the OutsideLink consume ARP and ND,
// and hands the rest to EdgeForwarder::from_outside(). poll() applies
// queued table changes between batches, and tick() runs the Vtep, tunnel
// and neighbor timers and tells the OutsideLink which LAN edges are up.
//
// Not thread-safe: the first build runs the sideband, the underlay and
// the outside port on one thread. EdgeTable already splits control and
// data-plane work for when they part.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "helm/oar_link.hpp"
#include "helm/role_enrollment.hpp"
#include "oar/net/bulk_channel.hpp"
#include "oar/net/credentials.hpp"
#include "oar/net/edge/edge_config.hpp"
#include "oar/net/edge/edge_forwarder.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "oar/net/edge/outside_link.hpp"
#include "oar/net/mapping_table.hpp"
#include "oar/net/mtu.hpp"
#include "oar/net/net_role.hpp"
#include "oar/net/tunnel.hpp"
#include "oar/net/tunnel_peers.hpp"
#include "oar/net/udp_endpoint.hpp"
#include "oar/net/vtep.hpp"

namespace ak::oar::net::edge {

// health's fault_code bit for an edge role, beside the net_fault_* bits.
inline constexpr std::uint16_t edge_fault_no_next_hop = 0x0008;

struct EdgeRoleConfig {
    using Clock = std::chrono::steady_clock;

    Ipv6Address vtep{};          // this VTEP's underlay address
    std::uint64_t server_id{0};  // edge_mapping frames must name this server; non-zero
    MtuPlan mtu{};               // the underlay plan; guest_mtu is the inner MTU
    VtepConfig vtep_config{};
    // WireGuard between the Vtep and the underlay; empty runs without one
    // (tests).
    std::optional<TunnelConfig> tunnel;
    EdgeConfig edge;           // the operator file
    MacAddress outside_mac{};  // the outside port's
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
    // This run's edge_status epoch; 0 draws a random one.
    std::uint64_t epoch{0};
};

// The bulk channel's counters (task 19) are the base's.
struct EdgeRoleCounters : BulkChannelCounters {
    std::uint64_t mapping_submitted{0};  // frames the table took (any EdgeSubmit)
    std::uint64_t mapping_undecodable{0};
    std::uint64_t mapping_wrong_server{0};
    std::uint64_t mapping_bad_signature{0};
    std::uint64_t mapping_refused{0};     // a part mismatch or over capacity
    std::uint64_t host_frames{0};         // data frames handed to the forwarder
    std::uint64_t host_frame_too_big{0};  // inner frames over the frame buffer
    std::uint64_t tunnel_keys_refused{0};
    std::uint64_t credentials_refused{0};
    // Edge groups (fleet-scale-networking task 14): EdgeGroup frames
    // taken, no newer than the one held, undecodable or badly signed; and
    // EdgeMappings for a group other than the role's.
    std::uint64_t group_applied{0};
    std::uint64_t group_redelivered{0};
    std::uint64_t group_undecodable{0};
    std::uint64_t group_bad_signature{0};
    std::uint64_t mapping_wrong_group{0};
    // Forward mode (task 15): peer groups taken, refused past
    // max_peer_groups, and transit frames from a sender in no known group.
    std::uint64_t peer_groups_applied{0};
    std::uint64_t peer_groups_refused{0};
    std::uint64_t transit_refused{0};
};

// The most other edge groups an edge role keeps for forward mode.
inline constexpr std::size_t max_peer_groups = 256;

class EdgeRole final : public helm::OarHandler {
public:
    // `sender` is the underlay and `port` the outside port; both, and
    // `observer` (may be null), must outlive the role. `verifier` checks
    // the controller's edge_mapping and tunnel_peers signatures.
    [[nodiscard]] static auto create(EdgeRoleConfig config, MapVerifier verifier,
                                     DatagramSender& sender, OutsidePort& port,
                                     PeerObserver* observer)
        -> std::expected<std::unique_ptr<EdgeRole>, std::string>;

    EdgeRole(const EdgeRole&) = delete;
    auto operator=(const EdgeRole&) -> EdgeRole& = delete;
    EdgeRole(EdgeRole&&) = delete;
    auto operator=(EdgeRole&&) -> EdgeRole& = delete;
    ~EdgeRole() override;

    // helm::OarHandler
    auto function_inventory() -> std::expected<helm::oar::Inventory, helm::oar::Status> override;
    auto prepare_function(const helm::oar::PrepareFunction& request) -> helm::oar::Status override;
    auto clean_function(const helm::oar::CleanFunction& request) -> helm::oar::Status override;
    auto deliver_key(const helm::oar::DeliverKey& request) -> helm::oar::Status override;
    auto drop_key(const helm::oar::DropKey& request) -> helm::oar::Status override;
    auto map_update(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto health() -> std::expected<helm::oar::Health, helm::oar::Status> override;
    auto set_tunnel_key(const helm::oar::SetTunnelKey& request) -> helm::oar::Status override;
    auto set_tunnel_peer(const helm::oar::SetTunnelPeer& request) -> helm::oar::Status override;
    auto remove_tunnel_peer(const helm::oar::RemoveTunnelPeer& request)
        -> helm::oar::Status override;
    auto tunnel_peers(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto vtep_credential(std::span<const std::byte> frame) -> helm::oar::Status override;
    // The role's edge group (task 14): the newest EdgeGroup listing this
    // VTEP makes it a member, after which only EdgeMappings for that
    // group (or the whole region, edge_group_id 0) are taken. One that
    // does not list it leaves the role in no group, taking only 0's.
    auto edge_group(std::span<const std::byte> frame) -> helm::oar::Status override;
    // The group this role serves, if any.
    [[nodiscard]] auto group_id() const noexcept -> std::optional<std::uint32_t> {
        return _group_id;
    }
    // Forward mode (task 15): a frame flagged peer is another group of the
    // cell, kept (newest version per group) as a forward target; it never
    // changes this role's own group.
    [[nodiscard]] auto peer_group_count() const noexcept -> std::size_t {
        return _peer_groups.size();
    }
    auto credential_revocations(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto edge_mapping(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto edge_status() -> std::expected<helm::oar::EdgeStatus, helm::oar::Status> override;
    auto edge_usage(std::uint32_t cursor)
        -> std::expected<helm::oar::EdgeUsagePage, helm::oar::Status> override;

    // The bulk channel (task 19), as NetRole's: it starts once both its
    // configuration and a role certificate (set_bulk_tls) are present.
    // A configuration without `verify` gets one that decodes the frame
    // and checks it names this server (the signature is checked on the
    // role's thread, as for a frame sent inline).
    auto frame_notice(std::span<const std::byte> notice) -> helm::oar::Status override;
    auto stream_status(std::uint32_t cursor)
        -> std::expected<helm::oar::StreamStatusPage, helm::oar::Status> override;
    auto cert_request() -> std::expected<helm::oar::CertAnswer, helm::oar::Status> override;
    auto role_certificate(std::span<const std::byte> chain) -> helm::oar::Status override;
    // `enrollment` must outlive the role; its Apply should call
    // set_bulk_tls. Without one the role answers both unsupported.
    auto set_enrollment(helm::RoleEnrollment& enrollment) noexcept -> void {
        _enrollment = &enrollment;
    }
    auto set_bulk_tls(const tls::Config& config) -> void { _bulk.set_tls(config); }
    auto set_bulk_channel(BulkFetchConfig config) -> void;
    // That default check, run on the worker's thread: it only decodes.
    [[nodiscard]] auto bulk_verify() const
        -> std::function<bool(proto::FrameKind, std::span<const std::byte>)>;
    // Uses `worker` as the channel instead (tests, with a fake source).
    auto set_bulk_worker(std::unique_ptr<BulkWorker> worker,
                         std::chrono::milliseconds probe_interval = std::chrono::seconds{60})
        -> void {
        _bulk.set_worker(std::move(worker), probe_interval);
    }
    [[nodiscard]] auto bulk_worker() noexcept -> BulkWorker* { return _bulk.worker(); }
    [[nodiscard]] auto bulk_up() const noexcept -> bool { return _bulk.up(); }
    // Notices whose frames must come over OarLink instead, oldest first;
    // one is let go once the table has accepted its sequence by any path.
    [[nodiscard]] auto pending_notices() const noexcept -> const std::deque<proto::FrameNotice>& {
        return _bulk.pending();
    }
    // Appends the bulk worker's eventfd, so the caller's poll wakes for
    // finished fetches; poll() then takes them.
    auto bulk_poll_fds(std::vector<pollfd>& out) const -> void { _bulk.poll_fds(out); }

    // One datagram from the underlay: through the tunnel if there is one,
    // the Vtep, then the forwarder. True if a data frame reached it.
    auto receive(std::span<const std::byte> datagram, const Ipv6Address& outer_src,
                 VtepClock::time_point now) -> bool;
    // Reads up to `budget` datagrams from `endpoint` as receive() does;
    // returns how many were read.
    auto pump(DatagramEndpoint& endpoint, std::span<std::byte> buffer, std::size_t budget,
              VtepClock::time_point now) -> std::size_t;
    // One frame from the outside port (rewritten in place when forwarded).
    auto outside(std::span<std::byte> frame, VtepClock::time_point now) -> void;
    // Takes finished bulk fetches, then applies queued edge table changes;
    // returns the entries applied.
    auto poll() -> std::size_t;
    // Runs the Vtep, tunnel and neighbor timers; returns when it next
    // needs to run.
    auto tick(VtepClock::time_point now) -> VtepClock::time_point;

    [[nodiscard]] auto table() -> EdgeTable& { return _table; }
    [[nodiscard]] auto forwarder() -> EdgeForwarder& { return *_forwarder; }
    [[nodiscard]] auto link() -> OutsideLink& { return *_link; }
    [[nodiscard]] auto vtep() -> Vtep& { return *_vtep; }
    [[nodiscard]] auto tunnel() -> Tunnel* { return _tunnel.get(); }
    [[nodiscard]] auto peer_set() -> TunnelPeerSet* { return _peer_set.get(); }
    [[nodiscard]] auto epoch() const noexcept -> std::uint64_t { return _config.epoch; }
    [[nodiscard]] auto counters() const noexcept -> const EdgeRoleCounters& { return _counters; }

private:
    EdgeRole(EdgeRoleConfig config, MapVerifier verifier);

    // Every installed peer and the configured LAN edges, as Vtep peers.
    auto refresh_peers() -> void;
    auto refresh_transit() -> void;
    [[nodiscard]] auto group_role(const Ipv6Address& vtep) const -> bool;
    auto usage_snapshot() -> helm::oar::EdgeUsagePager::Snapshot;
    // A datagram the tunnel opened (or the clear one): Vtep, then forwarder.
    auto deliver(std::span<const std::byte> payload, const Ipv6Address& src,
                 VtepClock::time_point now) -> bool;

    EdgeRoleConfig _config;
    MapVerifier _verifier;
    std::optional<std::uint32_t> _group_id;                         // the group listing this VTEP
    std::optional<std::pair<std::uint32_t, std::uint64_t>> _group;  // last applied (id, version)
    std::vector<Ipv6Address> _group_roles;                          // own group's, sorted
    struct PeerGroup {
        std::uint64_t version{0};
        std::vector<Ipv6Address> roles;  // sorted
    };
    std::map<std::uint32_t, PeerGroup> _peer_groups;
    MappingTable _mappings;  // always empty: an edge maps no NICs
    std::unique_ptr<Tunnel> _tunnel;
    std::unique_ptr<TunnelPeerSet> _peer_set;
    std::unique_ptr<CredentialStore> _credentials;
    std::unique_ptr<Vtep> _vtep;
    EdgeTable _table;
    std::unique_ptr<OutsideLink> _link;
    std::unique_ptr<EdgeForwarder> _forwarder;
    helm::oar::EdgeUsagePager _usage;
    helm::oar::StreamStatusPager _stream_status;
    std::vector<std::byte> _frame;  // the inner frame being forwarded
    EdgeRoleConfig::Clock::time_point _started;
    EdgeRoleCounters _counters;
    helm::RoleEnrollment* _enrollment{nullptr};
    BulkChannel _bulk;  // after _counters, which it counts in
};

}  // namespace ak::oar::net::edge
