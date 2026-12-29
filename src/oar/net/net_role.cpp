// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/net_role.hpp"

#include <algorithm>
#include <format>
#include <iterator>
#include <limits>
#include <random>
#include <utility>
#include <variant>

#include <poll.h>
#include <unistd.h>

#include "proto/group_members.hpp"
#include "proto/group_policy.hpp"
#include "proto/map_update.hpp"
#include "proto/provisioning.hpp"
#include "proto/vpc_config.hpp"

namespace ak::oar::net {

namespace {

namespace oar = helm::oar;

// Placeholder NIC IDs: a block at the top of the space, below the broadcast
// ID, one per function number. The controller allocates NIC IDs from the
// bottom, and a placeholder is never connected anyway; the range only keeps
// the IDs valid and distinct.
constexpr std::uint64_t placeholder_nic_base = 0xFFFF'FFFE'0000'0000;
// Longest wait between two VSwitch::poll() calls from tick().
constexpr std::chrono::seconds vswitch_poll_interval{1};
// Metadata packets read from the TUN per poll().
constexpr std::size_t metadata_budget = 64;
// Storage replies per poll: a guest's I/O, so more than metadata's.
constexpr std::size_t storage_budget = 256;
// Frames read from one guest port per poll().
constexpr std::size_t guest_port_budget = 64;

// The nat_usage epoch: non-zero and fresh each time the role starts, so
// helm tells a restart (counters from zero) from a reading.
auto random_epoch() -> std::uint64_t {
    std::random_device rd;
    std::uint64_t e = 0;
    while (e == 0) {
        e = (std::uint64_t{rd()} << 32U) | rd();
    }
    return e;
}

constexpr std::byte placeholder_mac_head{0x02};  // locally administered unicast
constexpr std::byte placeholder_mac_fill{0xFF};
constexpr unsigned byte_bits = 8;
constexpr std::size_t mac_board = 3;
constexpr std::size_t mac_fn_high = 4;
constexpr std::size_t mac_fn_low = 5;

// The version of a per-VPC frame kind applied for `vni`; 0 for none.
auto applied_version(const std::map<std::uint32_t, std::uint64_t>& versions, std::uint32_t vni)
    -> std::uint64_t {
    const auto it = versions.find(vni);
    return it == versions.end() ? 0 : it->second;
}

// The VSwitch's config from a decoded VpcConfig version 3 frame.
// decode_vpc_config already checked every value; the VSwitch checks the
// result again.
auto to_vpc_config(const proto::VpcConfigFrame& f) -> VpcConfig {
    VpcConfig c{.gateway_mac = f.gateway_mac,
                .ipv4_blocks = {},
                .ipv6_block = f.ipv6_block,
                .subnets = {},
                .dns4 = f.dns4,
                .dns6 = f.dns6,
                .domain = f.domain,
                .lease_seconds = f.lease_seconds,
                .tables = {}};
    for (const auto& b : f.ipv4_blocks) {
        c.ipv4_blocks.push_back({.address = b.prefix, .length = b.length});
    }
    for (const auto& s : f.subnets) {
        c.subnets.push_back({.id = s.subnet_id,
                             .ipv4 = {.address = s.ipv4_prefix, .length = s.ipv4_length},
                             .gateway = proto::vpc_subnet_gateway(s),
                             .ipv6_prefix = s.ipv6_prefix,
                             .table = s.table});
    }
    for (const auto& t : f.tables) {
        VpcRouteTable& table = c.tables.emplace_back();
        table.table = t.table;
        table.main = t.main;
        for (const auto& r : t.routes) {
            const bool local = r.kind == proto::RouteKind::local;
            table.routes.push_back(
                {.ipv6 = r.family == proto::RouteFamily::ipv6,
                 .prefix = r.prefix,
                 .length = r.length,
                 .target = local ? geneve::nic_invalid : geneve::NicId{r.target_nic},
                 .local = local,
                 .gateway = r.kind == proto::RouteKind::igw    ? GatewayKind::igw
                            : r.kind == proto::RouteKind::eigw ? GatewayKind::eigw
                            : r.kind == proto::RouteKind::nat  ? GatewayKind::nat
                                                               : GatewayKind::none});
        }
    }
    for (const auto& g : f.gateways) {
        VpcGateway& out = c.gateways.emplace_back();
        out.id = g.gateway_id;
        switch (g.kind) {
            case proto::GatewayKind::igw:
                out.kind = GatewayKind::igw;
                break;
            case proto::GatewayKind::eigw:
                out.kind = GatewayKind::eigw;
                break;
            case proto::GatewayKind::nat:
                out.kind = GatewayKind::nat;
                out.subnet_id = g.subnet_id;
                out.addresses = g.addresses;
                for (const auto& b : g.blocks) {
                    out.blocks.push_back({.address_index = b.address_index, .block = b.block});
                }
                break;
        }
    }
    return c;
}

auto to_map_update(const proto::MapUpdate& u) -> MapUpdate {
    MapUpdate out{.vni = u.vni, .version = u.map_version, .entries = {}};
    out.entries.reserve(u.entries.size());
    for (const auto& e : u.entries) {
        out.entries.push_back({.nic_id = geneve::NicId{e.nic_id},
                               .mac = e.mac,
                               .owner_vtep = e.owner_vtep,
                               .source_dest_check = e.source_dest_check,
                               .subnet_id = e.subnet_id,
                               .security_groups_enforced = e.security_groups_enforced});
    }
    return out;
}

// The proxy addresses carried by the same frame (format v2). decode
// guarantees what set_neighbors() checks: unicast, unique, and every NIC
// listed in the frame.
auto to_neighbors(const proto::MapUpdate& u) -> NeighborUpdate {
    NeighborUpdate out{.vni = u.vni, .ipv4 = {}, .ipv6 = {}};
    out.ipv4.reserve(u.ipv4.size());
    for (const auto& g : u.ipv4) {
        out.ipv4.push_back({.ip = g.address, .nic = geneve::NicId{g.nic_id}});
    }
    out.ipv6.reserve(u.ipv6.size());
    for (const auto& g : u.ipv6) {
        out.ipv6.push_back({.ip = g.address, .nic = geneve::NicId{g.nic_id}});
    }
    return out;
}

static_assert(proto::max_group_groups_per_nic == group_max_groups_per_nic_max);

// The VSwitch's policy from a decoded frame. decode_group_policy already
// checked the mode and limits against the same bounds; the VSwitch checks
// them again.
auto to_group_policy(const proto::GroupPolicy& p) -> GroupPolicy {
    return {.mode = p.mode == proto::GroupMode::multicast ? GroupMode::multicast : GroupMode::drop,
            .rate_frames = p.rate_frames,
            .burst_frames = p.burst_frames,
            .rate_bytes = p.rate_bytes,
            .burst_bytes = p.burst_bytes,
            .max_remote_vteps = p.max_remote_vteps,
            .max_groups_per_nic = p.max_groups_per_nic};
}

// A version 2 frame's per-subnet policies (vpc-subnets-routing task 12).
auto to_subnet_policies(const proto::GroupPolicy& p) -> std::vector<SubnetGroupPolicy> {
    std::vector<SubnetGroupPolicy> out;
    out.reserve(p.subnets.size());
    for (const proto::GroupSubnetLimits& s : p.subnets) {
        out.push_back({.subnet = s.subnet_id,
                       .policy = {.mode = GroupMode::multicast,
                                  .rate_frames = s.rate_frames,
                                  .burst_frames = s.burst_frames,
                                  .rate_bytes = s.rate_bytes,
                                  .burst_bytes = s.burst_bytes,
                                  .max_remote_vteps = s.max_remote_vteps,
                                  .max_groups_per_nic = s.max_groups_per_nic}});
    }
    return out;
}

// The VSwitch's lists from a decoded frame.
auto to_group_members(const proto::GroupMembers& m) -> GroupMembers {
    GroupMembers out;
    for (const auto& g : m.groups) {
        out.emplace(igmp::Group{.ipv6 = g.family == proto::RouteFamily::ipv6, .address = g.group},
                    g.vteps);
    }
    return out;
}

}  // namespace

auto placeholder_identity(oar::FunctionNumber fn, std::uint16_t mtu, std::uint8_t board)
    -> NicIdentity {
    MacAddress mac{};
    mac.fill(placeholder_mac_fill);
    mac[0] = placeholder_mac_head;
    mac[mac_board] = static_cast<std::byte>(board);
    mac[mac_fn_high] = static_cast<std::byte>(fn >> byte_bits);
    mac[mac_fn_low] = static_cast<std::byte>(fn & 0xFFU);
    return {.nic_id = geneve::NicId{placeholder_nic_base | fn}, .mac = mac, .mtu = mtu};
}

NetRole::NetRole(NetRoleConfig config, MapVerifier verifier)
    : _config{std::move(config)},
      _verifier{std::move(verifier)},
      _mappings{_config.vtep},
      _nat_usage{random_epoch()},
      _streams{
          StreamApplier::Hooks{
              .check = [this](const StreamChange& c) { return check_stream(c); },
              .publish = [this](const StreamChange& c) { publish_stream(c); },
              .wipe =
                  [this](std::uint32_t vni, const std::shared_ptr<const VniState>& /*previous*/) {
                      wipe_stream(vni);
                  }},
          StreamApplierConfig{.max_held = default_max_held_deltas,
                              .gap_timeout = default_gap_timeout,
                              .held_budget = _config.budgets.held_deltas}},
      _lookups{_config.lookups},
      _bulk{_counters,
            BulkChannel::Hooks{
                .deliver =
                    [this](const FetchResult& r) {
                        if (r.notice.kind != proto::FrameKind::vpc_stream) {
                            return false;  // kept for take_fetched()
                        }
                        // Applied here, as if helm had sent it in chunks.
                        static_cast<void>(vpc_stream(r.frame));
                        return true;
                    },
                .superseded = [this](const proto::FrameNotice& n) { return notice_superseded(n); },
                .started = [this] { start_lookups(); },
                .clock = _config.clock}} {}

NetRole::~NetRole() = default;

auto NetRole::create(NetRoleConfig config, const std::vector<NetTransport*>& transports,
                     MapVerifier verifier, DatagramSender& sender, PeerObserver* observer,
                     const std::vector<GuestPort*>& guest_ports)
    -> std::expected<std::unique_ptr<NetRole>, std::string> {
    const std::size_t function_count = transports.size() + guest_ports.size();
    if (function_count == 0 || function_count > std::numeric_limits<oar::FunctionNumber>::max()) {
        return std::unexpected("need between 1 and 65535 functions");
    }
    if (!verifier) {
        return std::unexpected("no map_update verifier");
    }
    if (config.server_id == 0) {
        return std::unexpected("server ID must be non-zero");
    }
    if (std::ranges::all_of(config.vtep, [](std::byte b) { return b == std::byte{0}; })) {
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
    if (config.mtu_grace < std::chrono::milliseconds::zero()) {
        return std::unexpected("negative MTU grace");
    }
    if (config.mtu_grace == std::chrono::milliseconds::zero()) {
        config.mtu_grace = 2 * config.vtep_config.probe_interval;
    }
    if (!config.clock) {
        config.clock = [] { return NetRoleConfig::Clock::now(); };
    }
    config.vtep_config.max_payload = config.mtu.max_geneve_payload;

    std::unique_ptr<NetRole> role{new NetRole{std::move(config), std::move(verifier)}};
    DatagramSender* underlay = &sender;
    if (role->_config.tunnel) {
        auto tc = *role->_config.tunnel;
        tc.peer_port = role->_config.vtep_config.peer_port;
        // Credentials (fleet-scale-networking task 2) are checked against the
        // same wall clock the tunnel stamps handshakes with.
        role->_credentials =
            std::make_unique<CredentialStore>(CredentialConfig{.server_id = role->_config.server_id,
                                                               .vtep = role->_config.vtep,
                                                               .skew = std::chrono::minutes{5},
                                                               .wall_clock = tc.wall_clock},
                                              role->_verifier);
        auto tunnel = Tunnel::create(sender, std::move(tc));
        if (!tunnel) {
            return std::unexpected(std::format("tunnel: {}", to_string(tunnel.error())));
        }
        role->_tunnel = std::move(*tunnel);
        // Certified peers (task 3): peers outside every peer list are
        // admitted by credential. Until helm delivers this role's own
        // credential it offers none, so only list peers can reach it.
        role->_tunnel->set_credentials(role->_credentials.get());
        // The same controller keys sign MapUpdates and TunnelPeers frames.
        role->_peer_set = std::make_unique<TunnelPeerSet>(*role->_tunnel, role->_config.server_id,
                                                          role->_config.vtep, role->_verifier);
        underlay = role->_tunnel.get();
    }
    auto vtep = Vtep::create(role->_mappings, *underlay, observer, role->_config.vtep_config);
    if (!vtep) {
        return std::unexpected(std::format("vtep: {}", to_string(vtep.error())));
    }
    role->_vtep = std::move(*vtep);
    role->_vswitch = std::make_unique<VSwitch>(role->_mappings, *role->_vtep, VSwitch::Clock::now,
                                               role->_config.flows);
    NetRole* const self = role.get();
    role->_vswitch->set_lookup_handlers(
        {.transmit =
             [self](const LookupMiss& m, const TxFrame& f) {
                 return self->hold_lookup(m, HeldPacket{.receive = false,
                                                        .source = f.source,
                                                        .vni = m.vni,
                                                        .protocol = geneve::protocol_ethernet,
                                                        .nics = std::nullopt,
                                                        .outer_src = {},
                                                        .frame = {f.frame.begin(), f.frame.end()}});
             },
         .receive =
             [self](const LookupMiss& m, const geneve::Packet& p, const Ipv6Address& outer) {
                 return self->hold_lookup(m, HeldPacket{.receive = true,
                                                        .source = {},
                                                        .vni = p.vni,
                                                        .protocol = p.protocol,
                                                        .nics = p.nics,
                                                        .outer_src = outer,
                                                        .frame = {p.inner.begin(), p.inner.end()}});
             }});
    role->_started = role->_config.clock();
    role->_slots.resize(function_count);
    // One record per NIC the role can host; the same controller keys sign
    // MapUpdates and InstanceMetadata frames.
    role->_metadata =
        std::make_unique<MetadataStore>(role->_config.server_id, function_count, role->_verifier);
    if (role->_config.storage_tun_fd >= 0 && role->_config.storage_vm) {
        ::close(std::exchange(role->_config.storage_tun_fd, -1));
        return std::unexpected("storage target: a TUN or a storage VM, not both");
    }
    if (role->_config.storage_tun_fd >= 0) {
        role->start_storage();
    } else if (role->_config.storage_vm) {
        role->start_storage_vm();
    }
    if (role->_config.metadata) {
        if (auto r = role->start_metadata(); !r) {
            return std::unexpected(std::format("metadata: {}", r.error()));
        }
    }
    for (std::size_t i = 0; i < transports.size(); ++i) {
        NetTransport* t = transports[i];
        if (t == nullptr) {
            return std::unexpected(std::format("function {}: no transport", i));
        }
        const auto fn = static_cast<oar::FunctionNumber>(i);
        auto f = VirtioNetFunction::create(
            {.identity = placeholder_identity(fn, role->_config.mtu.guest_mtu,
                                              role->_config.placeholder_board),
             .queue_size = role->_config.queue_size,
             .tx_budget = role->_config.tx_budget},
            t->memory(), t->interrupts(), *role->_vswitch);
        if (!f) {
            return std::unexpected(std::format("function {}: {}", i, to_string(f.error())));
        }
        role->_slots[i].function = std::move(*f);
        if (auto ok = t->bind(role->_slots[i].function->pci()); !ok) {
            return std::unexpected(std::format("function {}: {}", i, ok.error()));
        }
    }
    for (std::size_t i = 0; i < guest_ports.size(); ++i) {
        const std::size_t n = transports.size() + i;
        GuestPort* p = guest_ports[i];
        if (p == nullptr) {
            return std::unexpected(std::format("function {}: no guest port", n));
        }
        const auto fn = static_cast<oar::FunctionNumber>(n);
        if (auto ok = p->control().set_mac(placeholder_identity(fn, role->_config.mtu.guest_mtu,
                                                                role->_config.placeholder_board)
                                               .mac);
            !ok) {
            return std::unexpected(std::format("function {}: placeholder MAC: {}", n, ok.error()));
        }
        role->_slots[n].port = p;
    }
    return role;
}

auto NetRole::slot(oar::FunctionNumber fn) -> Slot* {
    return fn < _slots.size() ? &_slots[fn] : nullptr;
}

auto NetRole::attached(oar::FunctionNumber fn) const -> std::optional<geneve::NicId> {
    return fn < _slots.size() ? _slots[fn].nic : std::nullopt;
}

auto NetRole::function(oar::FunctionNumber fn) -> VirtioNetFunction* {
    Slot* s = slot(fn);
    return s == nullptr ? nullptr : s->function.get();
}

auto NetRole::guest_port(oar::FunctionNumber fn) -> GuestPort* {
    Slot* s = slot(fn);
    return s == nullptr ? nullptr : s->port;
}

auto NetRole::guest_poll_fds(std::vector<pollfd>& out) const -> void {
    for (const auto& s : _slots) {
        if (s.port != nullptr) {
            out.push_back({.fd = s.port->poll_fd(), .events = POLLIN, .revents = 0});
        }
    }
}

auto NetRole::function_inventory() -> std::expected<oar::Inventory, oar::Status> {
    oar::Inventory inv{.role = oar::Role::net, .vtep = _config.vtep, .functions = {}};
    inv.functions.reserve(_slots.size());
    for (std::size_t i = 0; i < _slots.size(); ++i) {
        inv.functions.push_back(
            {.fn = static_cast<oar::FunctionNumber>(i), .type = helm::FunctionType::nic_vf});
    }
    return inv;
}

auto NetRole::prepare_function(const oar::PrepareFunction& request) -> oar::Status {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return oar::Status::unknown_function;
    }
    const auto* cfg = std::get_if<oar::NicConfig>(&request.config);
    if (request.type != helm::FunctionType::nic_vf || cfg == nullptr) {
        return oar::Status::wrong_type;
    }
    if (s->nic) {
        return oar::Status::busy;  // helm cleans a function before preparing it again
    }
    const geneve::NicId nic{cfg->nic_id};
    if (_vswitch->attached(nic)) {
        return oar::Status::busy;  // that NIC is already on another function here
    }
    const NicIdentity identity{.nic_id = nic, .mac = cfg->mac, .mtu = _config.mtu.guest_mtu};
    if (!validate(identity)) {
        return oar::Status::bad_request;
    }
    // The BlueField-2 mailbox function's MAC (host-model-profiles task 3):
    // a guest NIC carrying it would be a second mailbox candidate to
    // hull-init, which then refuses to boot.
    if (proto::is_mailbox_function_mac(identity.mac)) {
        return oar::Status::bad_request;
    }
    if (s->port != nullptr) {
        // The host function takes helm's MAC before any frame of the NIC's
        // is switched; a failure leaves the placeholder in place.
        if (!s->port->control().set_mac(identity.mac)) {
            static_cast<void>(s->port->control().set_mac(
                placeholder_identity(request.fn, _config.mtu.guest_mtu, _config.placeholder_board)
                    .mac));
            return oar::Status::failed;
        }
        if (!_vswitch->attach(nic, *s->port, _config.mtu.guest_mtu)) {
            static_cast<void>(s->port->control().set_mac(
                placeholder_identity(request.fn, _config.mtu.guest_mtu, _config.placeholder_board)
                    .mac));
            return oar::Status::failed;
        }
        s->nic = nic;
        s->vm = request.vm_id;
        _nic_vnis.insert_or_assign(cfg->nic_id, cfg->vni);
        _security_nic_vnis.insert_or_assign(cfg->nic_id, cfg->vni);
        return oar::Status::ok;
    }
    if (!s->function->reassign(identity)) {
        return oar::Status::failed;
    }
    if (!_vswitch->attach(nic, *s->function, _config.mtu.guest_mtu)) {
        static_cast<void>(s->function->reassign(
            placeholder_identity(request.fn, _config.mtu.guest_mtu, _config.placeholder_board)));
        return oar::Status::failed;
    }
    s->nic = nic;
    s->vm = request.vm_id;
    _nic_vnis.insert_or_assign(cfg->nic_id, cfg->vni);
    _security_nic_vnis.insert_or_assign(cfg->nic_id, cfg->vni);
    return oar::Status::ok;
}

auto NetRole::held_functions() -> std::expected<std::vector<oar::HeldFunction>, oar::Status> {
    std::vector<oar::HeldFunction> held;
    for (std::size_t fn = 0; fn < _slots.size(); ++fn) {
        if (_slots[fn].nic) {
            held.push_back({.fn = static_cast<oar::FunctionNumber>(fn),
                            .type = helm::FunctionType::nic_vf,
                            .vm_id = _slots[fn].vm});
        }
    }
    return held;
}

auto NetRole::start_storage() -> void {
    const int fd = std::exchange(_config.storage_tun_fd, -1);  // owned by the tap
    _st_aliases = std::make_unique<AliasTable>();
    // The VSwitch hands over only what a NIC's access allows, so the tap
    // need not ask again.
    _st_tap = std::make_unique<MetadataTap>(
        fd, *_st_aliases, [](geneve::NicId) { return true; },
        [this](geneve::NicId nic, std::span<const std::byte> packet) {
            return _vswitch->inject_storage(nic, packet);
        },
        _config.clock, storage_service());
    _vswitch->set_storage_endpoint(_st_tap.get());
}

auto NetRole::start_storage_vm() -> void {
    _st_aliases = std::make_unique<AliasTable>();
    _st_vm = std::make_unique<StorageVmTarget>(
        _config.storage_vm->gateway, _config.storage_vm->function, *_st_aliases,
        [this](geneve::NicId nic, std::span<const std::byte> packet) {
            return _vswitch->inject_storage(nic, packet);
        },
        _config.clock);
    _vswitch->set_storage_endpoint(_st_vm.get());
}

auto NetRole::set_storage_access(oar::FunctionNumber fn, StorageAccess access) -> bool {
    if (fn >= _slots.size() || !_slots[fn].nic) {
        return false;
    }
    _vswitch->set_storage_access(*_slots[fn].nic, access);
    return true;
}

auto NetRole::storage_access(const oar::StorageAccessRequest& request) -> oar::Status {
    if (!_st_tap && !_st_vm) {
        return oar::Status::unsupported;
    }
    const StorageAccess access{.iscsi = request.allows(oar::StoragePort::iscsi),
                               .nvme_tcp = request.allows(oar::StoragePort::nvme_tcp)};
    return set_storage_access(request.fn, access) ? oar::Status::ok : oar::Status::unknown_function;
}

auto NetRole::start_metadata() -> std::expected<void, std::string> {
    const auto plumbing = *_config.metadata;
    _config.metadata->tun_fd = -1;  // owned below, or closed on failure
    _config.metadata->listen_fd = -1;
    auto key = TokenKey::generate();
    if (!key || plumbing.tun_fd < 0) {
        if (plumbing.tun_fd >= 0) {
            ::close(plumbing.tun_fd);
        }
        if (plumbing.listen_fd >= 0) {
            ::close(plumbing.listen_fd);
        }
        return std::unexpected(key ? "no TUN" : "token key: RNG failed");
    }
    _aliases = std::make_unique<AliasTable>();
    _md_server = std::make_unique<MetadataServer>(
        std::move(*key), [this](std::uint64_t nic) { return metadata_view(nic); });
    if (plumbing.listen_fd >= 0) {
        _md_server->listen(plumbing.listen_fd,
                           [this](const sockaddr_storage& peer, socklen_t length) {
                               return resolve_peer(*_aliases, peer, length);
                           });
    }
    _md_tap = std::make_unique<MetadataTap>(
        plumbing.tun_fd, *_aliases,
        [this](geneve::NicId nic) {
            const auto* r = _metadata->find(nic.value);
            return r != nullptr && r->http_endpoint == proto::MetadataEndpoint::enabled;
        },
        [this](geneve::NicId nic, std::span<const std::byte> packet) {
            return _vswitch->inject_metadata(nic, packet);
        },
        _config.clock);
    _vswitch->set_metadata_endpoint(_md_tap.get());
    return {};
}

auto NetRole::metadata_view(std::uint64_t nic_id) const -> MetadataView {
    MetadataView view;
    view.record = _metadata->find(nic_id);
    view.secrets = _metadata->secrets(nic_id);
    view.logins = _metadata->logins(nic_id);
    if (view.record == nullptr) {
        return view;
    }
    const geneve::NicId nic{nic_id};
    const auto binding = _mappings.snapshot()->lookup(nic);
    if (!binding) {
        return view;
    }
    view.network.mac = binding->mac;
    auto [ipv4, ipv6] = _vswitch->nic_addresses(binding->vni, nic);
    if (const VpcConfig* cfg = _vswitch->vpc_config(binding->vni); cfg != nullptr) {
        for (const auto& b : cfg->ipv4_blocks) {
            view.network.vpc4.push_back({.address = b.address, .length = b.length});
        }
        view.network.vpc6 = cfg->ipv6_block;
        if (const VpcSubnet* subnet = find_subnet(*cfg, binding->subnet_id); subnet != nullptr) {
            view.network.subnet_id = subnet->id;
            view.network.subnet4 = subnet->ipv4.address;
            view.network.subnet4_length = subnet->ipv4.length;
            view.network.subnet6 = subnet->ipv6_prefix;
            // local-ipv4 is the address DHCP hands out: the lowest in the
            // subnet (the table holds only addresses inside it).
            const auto inside = std::ranges::find_if(
                ipv4, [&](const neighbor::Ipv4Address& a) { return in_prefix(subnet->ipv4, a); });
            if (inside != ipv4.end()) {
                std::rotate(ipv4.begin(), inside, inside + 1);
            }
        }
    }
    view.network.ipv4 = std::move(ipv4);
    view.network.ipv6 = std::move(ipv6);
    return view;
}

auto NetRole::metadata_poll_fds(std::vector<pollfd>& out) const -> void {
    if (_st_tap) {
        out.push_back({.fd = _st_tap->fd(), .events = POLLIN, .revents = 0});
    }
    if (_md_tap) {
        out.push_back({.fd = _md_tap->fd(), .events = POLLIN, .revents = 0});
        _md_server->append_poll_fds(out);
    }
}

auto NetRole::release(oar::FunctionNumber fn, Slot& s) -> bool {
    if (s.nic) {
        static_cast<void>(_vswitch->detach(*s.nic));
        static_cast<void>(_metadata->drop(s.nic->value));
        if (_md_server) {
            _md_server->reset_nic(s.nic->value);
            _aliases->release(*s.nic, _config.clock());
        }
        if (_st_aliases) {
            _st_aliases->release(*s.nic, _config.clock());
        }
        s.nic.reset();
    }
    s.vm = 0;
    const auto placeholder =
        placeholder_identity(fn, _config.mtu.guest_mtu, _config.placeholder_board);
    if (s.port != nullptr) {
        // The host function goes back to its placeholder MAC, attached or
        // not: cleaning is how helm gets a known-empty function.
        return s.port->control().set_mac(placeholder.mac).has_value();
    }
    // Resets the function (queues, interrupts, driver state) even if it was
    // never attached: cleaning is how helm gets a known-empty function.
    return s.function->reassign(placeholder).has_value();
}

auto NetRole::clean_function(const oar::CleanFunction& request) -> oar::Status {
    Slot* s = slot(request.fn);
    if (s == nullptr) {
        return oar::Status::unknown_function;
    }
    if (request.action != helm::CleaningAction::reset_nic_vf) {
        return oar::Status::wrong_type;
    }
    return release(request.fn, *s) ? oar::Status::ok : oar::Status::failed;
}

auto NetRole::deliver_key(const oar::DeliverKey& /*request*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto NetRole::drop_key(const oar::DropKey& /*request*/) -> oar::Status {
    return oar::Status::unsupported;
}

auto NetRole::vpc_config(std::span<const std::byte> frame) -> oar::Status {
    auto config = proto::decode_vpc_config(frame);
    if (!config) {
        ++_counters.vpc_undecodable;
        return oar::Status::failed;
    }
    if (config->server_id != _config.server_id) {
        ++_counters.vpc_wrong_server;
        return oar::Status::failed;
    }
    if (!_verifier(proto::vpc_config_signed_bytes(frame), config->signature, config->key_id)) {
        ++_counters.vpc_bad_signature;
        return oar::Status::failed;
    }
    if (!frame_mode(config->vni, config->config_version,
                    applied_version(_vpc_versions, config->vni))) {
        return oar::Status::failed;
    }
    // Versions are looked at only after the signature, as for map_update.
    const auto applied = _vpc_versions.find(config->vni);
    if (applied != _vpc_versions.end()) {
        if (applied->second == config->config_version) {
            ++_counters.vpc_redelivered;
            return oar::Status::ok;
        }
        if (applied->second > config->config_version) {
            ++_counters.vpc_stale;
            return oar::Status::failed;
        }
    }
    if (!_vswitch->set_vpc_config(config->vni, to_vpc_config(*config))) {
        ++_counters.vpc_rejected;
        return oar::Status::failed;
    }
    _vpc_versions.insert_or_assign(config->vni, config->config_version);
    ++_counters.vpc_applied;
    // The subnets decide which guest addresses count (Requirement 2.6).
    if (!refresh_neighbors(config->vni)) {
        ++_counters.map_neighbors_rejected;
    }
    return oar::Status::ok;
}

auto NetRole::map_update(std::span<const std::byte> frame) -> oar::Status {
    auto update = proto::decode_map_update(frame);
    if (!update) {
        ++_counters.map_undecodable;
        return oar::Status::failed;
    }
    if (update->server_id != _config.server_id) {
        ++_counters.map_wrong_server;
        return oar::Status::failed;
    }
    if (!_verifier(proto::map_update_signed_bytes(frame), update->signature, update->key_id)) {
        ++_counters.map_bad_signature;
        return oar::Status::failed;
    }
    if (!frame_mode(update->vni, update->map_version, _mappings.snapshot()->version(update->vni))) {
        return oar::Status::failed;
    }
    // Checked after the signature, so an unsigned frame cannot probe which
    // versions are applied.
    if (_mappings.snapshot()->version(update->vni) == update->map_version) {
        ++_counters.map_redelivered;
        return oar::Status::ok;
    }
    // The role-wide NIC budget (Requirement 5.5) replaces the per-frame
    // cap across VNIs: the VNI's entries give way to the update's.
    if (const auto snap = _mappings.snapshot();
        update->entries.size() > snap->entries(update->vni).size() &&
        snap->nic_count() - snap->entries(update->vni).size() + update->entries.size() >
            _config.budgets.nic_entries) {
        ++_counters.map_over_budget;
        return oar::Status::failed;
    }
    if (!_mappings.apply(to_map_update(*update))) {
        ++_counters.map_rejected;
        return oar::Status::failed;
    }
    // The proxy follows the mapping. Its answers resolve each address
    // through the current snapshot, so the moment between the two calls
    // cannot answer for a NIC the new mapping dropped.
    _guest_addresses.insert_or_assign(update->vni, to_neighbors(*update));
    if (!refresh_neighbors(update->vni)) {
        ++_counters.map_neighbors_rejected;
        return oar::Status::failed;
    }
    ++_counters.map_applied;
    return oar::Status::ok;
}

auto NetRole::refresh_neighbors(std::uint32_t vni) -> bool {
    const auto it = _guest_addresses.find(vni);
    if (it == _guest_addresses.end()) {
        return true;  // no map_update yet: nothing to filter
    }
    const NeighborUpdate& all = it->second;
    const VpcConfig* const cfg = _vswitch->vpc_config(vni);
    NeighborUpdate next{.vni = vni, .ipv4 = {}, .ipv6 = {}};
    if (cfg == nullptr) {
        next = all;  // one L2 segment: every address counts
    } else {
        const auto snap = _mappings.snapshot();
        const auto subnet_of = [&](geneve::NicId nic) -> const VpcSubnet* {
            const auto binding = snap->lookup(nic);
            return binding ? find_subnet(*cfg, binding->subnet_id) : nullptr;
        };
        for (const auto& n : all.ipv4) {
            const VpcSubnet* const s = subnet_of(n.nic);
            if (s != nullptr && in_prefix(s->ipv4, n.ip)) {
                next.ipv4.push_back(n);
            } else {
                ++_counters.map_addr_outside_subnet;
            }
        }
        for (const auto& n : all.ipv6) {
            const VpcSubnet* const s = subnet_of(n.nic);
            if (s != nullptr && s->ipv6_prefix && in_prefix64(*s->ipv6_prefix, n.ip)) {
                next.ipv6.push_back(n);
            } else {
                ++_counters.map_addr_outside_subnet;
            }
        }
    }
    // Fail closed if refused (decode makes that unreachable): no proxy
    // answers or source matches for the VNI rather than stale ones.
    if (!_vswitch->set_neighbors(next)) {
        static_cast<void>(_vswitch->set_neighbors({.vni = vni, .ipv4 = {}, .ipv6 = {}}));
        return false;
    }
    return true;
}

auto NetRole::group_policy(std::span<const std::byte> frame) -> oar::Status {
    auto policy = proto::decode_group_policy(frame);
    if (!policy) {
        ++_counters.group_undecodable;
        return oar::Status::failed;
    }
    if (policy->server_id != _config.server_id) {
        ++_counters.group_wrong_server;
        return oar::Status::failed;
    }
    if (!_verifier(proto::group_policy_signed_bytes(frame), policy->signature, policy->key_id)) {
        ++_counters.group_bad_signature;
        return oar::Status::failed;
    }
    if (!frame_mode(policy->vni, policy->policy_version,
                    applied_version(_group_versions, policy->vni))) {
        return oar::Status::failed;
    }
    // Versions are looked at only after the signature, as for map_update.
    const auto applied = _group_versions.find(policy->vni);
    if (applied != _group_versions.end()) {
        if (applied->second == policy->policy_version) {
            ++_counters.group_redelivered;
            return oar::Status::ok;
        }
        if (applied->second > policy->policy_version) {
            ++_counters.group_stale;
            return oar::Status::failed;
        }
    }
    const bool set =
        policy->format == proto::group_policy_version_subnets
            ? _vswitch->set_subnet_group_policies(policy->vni, to_subnet_policies(*policy))
                  .has_value()
            : _vswitch->set_group_policy(policy->vni, to_group_policy(*policy)).has_value();
    if (!set) {
        ++_counters.group_rejected;
        return oar::Status::failed;
    }
    _group_versions.insert_or_assign(policy->vni, policy->policy_version);
    ++_counters.group_applied;
    return oar::Status::ok;
}

auto NetRole::usage_snapshot() -> oar::UsagePager::Snapshot {
    oar::UsagePager::Snapshot out;
    for (const auto& u : _vswitch->group_usage()) {
        const auto vni = _nic_vnis.find(u.nic.value);
        if (vni == _nic_vnis.end()) {
            ++_counters.usage_unknown_vni;  // unreachable: every attach goes through prepare
            continue;
        }
        out.push_back({.nic_id = u.nic.value,
                       .vni = vni->second,
                       .detached = u.detached,
                       .attachment = u.attachment,
                       .frames = u.meter.frames,
                       .bytes = u.meter.bytes,
                       .replicas_remote = u.meter.replicas_remote,
                       .replica_bytes_remote = u.meter.replica_bytes_remote,
                       .replicas_local = u.meter.replicas_local,
                       .replica_bytes_local = u.meter.replica_bytes_local,
                       .drop_policy = u.meter.drop_policy,
                       .drop_rate = u.meter.drop_rate,
                       .drop_fanout = u.meter.drop_fanout});
    }
    // Every final reading is in `out` now (the VSwitch hands each out once),
    // so the VNIs of NICs no longer attached are not needed again.
    std::erase_if(_nic_vnis,
                  [this](const auto& kv) { return !_vswitch->attached(geneve::NicId{kv.first}); });
    return out;
}

auto NetRole::group_usage(std::uint16_t cursor) -> std::expected<oar::UsagePage, oar::Status> {
    return _usage.page(cursor, [this] { return usage_snapshot(); });
}

auto NetRole::security_snapshot() -> oar::SecurityUsagePager::Snapshot {
    oar::SecurityUsagePager::Snapshot out;
    for (const auto& u : _vswitch->security_usage()) {
        const auto vni = _security_nic_vnis.find(u.nic.value);
        if (vni == _security_nic_vnis.end()) {
            ++_counters.usage_unknown_vni;  // unreachable: every attach goes through prepare
            continue;
        }
        const auto& m = u.meter;
        out.push_back({.nic_id = u.nic.value,
                       .vni = vni->second,
                       .detached = u.detached,
                       .attachment = u.attachment,
                       .allowed_out = m.allowed_out,
                       .allowed_in = m.allowed_in,
                       .drop_out_rule = m.drop_out_rule,
                       .drop_in_rule = m.drop_in_rule,
                       .drop_no_group = m.drop_no_group,
                       .drop_fragment = m.drop_fragment,
                       .drop_flow_limit = m.drop_flow_limit,
                       .drop_flow_budget = m.drop_flow_budget,
                       .flows_evicted = m.flows_evicted,
                       .flows_in_use = m.flows_in_use});
    }
    std::erase_if(_security_nic_vnis,
                  [this](const auto& kv) { return !_vswitch->attached(geneve::NicId{kv.first}); });
    return out;
}

auto NetRole::security_usage(std::uint16_t cursor)
    -> std::expected<oar::SecurityUsagePage, oar::Status> {
    return _security_usage.page(cursor, [this] { return security_snapshot(); });
}

auto NetRole::stream_status(std::uint32_t cursor)
    -> std::expected<oar::StreamStatusPage, oar::Status> {
    return _stream_status.page(cursor, [this] {
        const auto clamp = [](std::size_t v) {
            return static_cast<std::uint32_t>(
                std::min<std::size_t>(v, std::numeric_limits<std::uint32_t>::max()));
        };
        oar::StreamStatusPager::Snapshot out;
        const auto& sc = _streams.counters();
        auto& r = out.role;
        _bulk.prune();
        r.bulk_up = bulk_up();
        r.nic_entries = {.use = clamp(_mappings.snapshot()->nic_count()),
                         .budget = clamp(_config.budgets.nic_entries)};
        r.held_deltas = {.use = clamp(_streams.held_count()),
                         .budget = clamp(_streams.config().held_budget)};
        if (_tunnel) {
            const auto& cache = _tunnel->credential_cache();
            std::size_t certified = 0;
            for (const auto& p : _tunnel->peers()) {
                certified += p.certified ? 1 : 0;
            }
            r.certified_peers = {.use = clamp(certified), .budget = clamp(cache.capacity())};
            r.credentials = {.use = clamp(cache.size()), .budget = clamp(cache.capacity())};
        }
        r.lookup_cache = {.use = clamp(_lookups.size()), .budget = clamp(_config.lookups.entries)};
        r.pending_notices = clamp(_bulk.pending().size());
        r.refused = sc.refused;
        r.over_budget = sc.refused_over_budget + sc.held_over_budget + _counters.map_over_budget;
        r.deltas_dropped = sc.deltas_dropped;
        r.bulk_fallbacks = _counters.bulk_fallbacks;
        if (const auto* worker = _bulk.worker(); worker != nullptr) {
            const auto bc = worker->counters();
            r.bulk_bytes = bc.bytes;
            r.bulk_fetch_ms = bc.fetch_ms;
            for (const auto f : bc.failures) {
                r.bulk_failures += f;
            }
        }
        const auto snap = _mappings.snapshot();
        for (const auto& st : _streams.status(_config.clock ? _config.clock() : VtepClock::now())) {
            const auto bit = [](bool on, std::uint8_t b) { return on ? b : std::uint8_t{0}; };
            const auto flags = static_cast<std::uint8_t>(
                bit(st.gap, proto::stream_vni_gap) |
                bit(st.need_snapshot, proto::stream_vni_need_snapshot) |
                bit(st.lookup, proto::stream_vni_lookup) |
                bit(snap->stream(st.vni) != nullptr, proto::stream_vni_serving));
            out.vnis.push_back(
                {.vni = st.vni,
                 .incarnation = st.incarnation,
                 .sequence = st.sequence,
                 .flags = flags,
                 .oldest_hold_ms = clamp(static_cast<std::size_t>(st.oldest_hold.count()))});
        }
        return out;
    });
}

auto NetRole::nat_usage(std::uint32_t cursor) -> std::expected<oar::NatUsagePage, oar::Status> {
    return _nat_usage.page(cursor, [this] {
        oar::NatUsagePager::Snapshot out;
        for (const auto& u : _vswitch->nat_usage()) {
            const auto& m = u.meter;
            out.push_back({.gateway_id = u.gateway_id,
                           .vni = u.vni,
                           .blocks_held = m.blocks_held,
                           .pressure = m.pressure,
                           .flows_in_use = m.flows_in_use,
                           .busiest_ports = m.busiest_ports,
                           .drop_nat_ports = m.drop_nat_ports,
                           .drop_nat_protocol = m.drop_nat_protocol});
        }
        return out;
    });
}

auto NetRole::group_members(std::span<const std::byte> frame) -> oar::Status {
    auto members = proto::decode_group_members(frame);
    if (!members) {
        ++_counters.members_undecodable;
        return oar::Status::failed;
    }
    if (members->server_id != _config.server_id) {
        ++_counters.members_wrong_server;
        return oar::Status::failed;
    }
    if (!_verifier(proto::group_members_signed_bytes(frame), members->signature, members->key_id)) {
        ++_counters.members_bad_signature;
        return oar::Status::failed;
    }
    if (!frame_mode(members->vni, members->members_version,
                    applied_version(_members_versions, members->vni))) {
        return oar::Status::failed;
    }
    const auto applied = _members_versions.find(members->vni);
    if (applied != _members_versions.end()) {
        if (applied->second == members->members_version) {
            ++_counters.members_redelivered;
            return oar::Status::ok;
        }
        if (applied->second > members->members_version) {
            ++_counters.members_stale;
            return oar::Status::failed;
        }
    }
    if (!_vswitch->set_group_members(members->vni, to_group_members(*members))) {
        ++_counters.members_rejected;
        return oar::Status::failed;
    }
    _members_versions.insert_or_assign(members->vni, members->members_version);
    ++_counters.members_applied;
    return oar::Status::ok;
}

auto NetRole::security_policy(std::span<const std::byte> frame) -> oar::Status {
    auto policy = proto::decode_security_policy(frame);
    if (!policy) {
        ++_counters.security_undecodable;
        return oar::Status::failed;
    }
    if (policy->server_id != _config.server_id) {
        ++_counters.security_wrong_server;
        return oar::Status::failed;
    }
    if (!_verifier(proto::security_policy_signed_bytes(frame), policy->signature, policy->key_id)) {
        ++_counters.security_bad_signature;
        return oar::Status::failed;
    }
    if (!frame_mode(policy->vni, policy->policy_version,
                    applied_version(_security_versions, policy->vni))) {
        return oar::Status::failed;
    }
    const auto applied = _security_versions.find(policy->vni);
    if (applied != _security_versions.end()) {
        if (applied->second == policy->policy_version) {
            ++_counters.security_redelivered;
            return oar::Status::ok;
        }
        if (applied->second > policy->policy_version) {
            ++_counters.security_stale;
            return oar::Status::failed;
        }
    }
    const std::uint32_t vni = policy->vni;
    const std::uint64_t version = policy->policy_version;
    if (!_vswitch->set_security_policy(
            vni, std::make_shared<const proto::SecurityPolicy>(std::move(*policy)))) {
        ++_counters.security_rejected;
        return oar::Status::failed;
    }
    _security_versions.insert_or_assign(vni, version);
    ++_counters.security_applied;
    return oar::Status::ok;
}

auto NetRole::instance_metadata(std::span<const std::byte> frame) -> oar::Status {
    return accepted(_metadata->put(frame)) ? oar::Status::ok : oar::Status::failed;
}

auto NetRole::instance_secrets(const oar::InstanceSecrets& secrets) -> oar::Status {
    // The endpoint wipes `secrets` after this returns: copy the values.
    std::vector<InstanceSecret> kept;
    kept.reserve(secrets.secrets.size());
    for (const auto& s : secrets.secrets) {
        kept.push_back({.name = s.name, .value = s.value});
    }
    return _metadata->put_secrets(secrets.nic_id, std::move(kept)) ? oar::Status::ok
                                                                   : oar::Status::failed;
}

auto NetRole::storage_login(const oar::StorageLogin& login) -> oar::Status {
    if (login.fn >= _slots.size() || !_slots[login.fn].nic) {
        return oar::Status::unknown_function;
    }
    const auto nic = _slots[login.fn].nic->value;
    if (!login.access) {
        _metadata->remove_login(nic, login.volume_id);
        return oar::Status::ok;
    }
    const auto& a = *login.access;
    const bool nvme = a.interface == proto::GuestBlockInterface::nvme_tcp;
    // The request is wiped after this returns; the text is the copy kept.
    auto text = format_storage_login({.volume_id = login.volume_id,
                                      .interface = nvme ? "nvme-tcp" : "iscsi",
                                      .name = a.name,
                                      .user = a.user,
                                      .secret = a.secret,
                                      .peer_user = a.peer_user,
                                      .peer_secret = a.peer_secret});
    return _metadata->put_login(nic, login.volume_id, std::move(text)) ? oar::Status::ok
                                                                       : oar::Status::failed;
}

auto NetRole::group_membership(const oar::MembershipRequest& request)
    -> std::expected<oar::MembershipPage, oar::Status> {
    const auto generation = static_cast<std::uint32_t>(_vswitch->membership_changes());
    return _membership.page(request, generation, [this] {
        oar::MembershipPager::Snapshot out;
        for (const auto& m : _vswitch->memberships()) {
            out.push_back({.nic_id = m.nic.value,
                           .vni = m.vni,
                           .ipv6 = m.group.ipv6,
                           .group = m.group.address});
        }
        return out;
    });
}

auto NetRole::health() -> std::expected<oar::Health, oar::Status> {
    const auto up = std::chrono::duration_cast<std::chrono::seconds>(_config.clock() - _started);
    const auto secs = static_cast<std::uint64_t>(std::max<std::int64_t>(0, up.count()));
    const auto peers = _vtep->peers();
    std::uint16_t faults = 0;
    if (std::ranges::any_of(peers,
                            [](const PeerStatus& p) { return p.state == PeerState::down; })) {
        faults |= net_fault_peer_down;
    }
    // A peer counts while it is still up without mtu_ok and tick() has seen
    // it so for the whole grace; a probe that arrived since the last tick
    // clears it at once.
    if (std::ranges::any_of(peers, [this](const PeerStatus& p) {
            if (p.state != PeerState::up || p.mtu_ok) {
                return false;
            }
            const auto it = _mtu_unproven.find(p.vtep);
            return it != _mtu_unproven.end() && _last_tick - it->second >= _config.mtu_grace;
        })) {
        faults |= net_fault_mtu;
    }
    if (_tunnel && !_tunnel->public_key()) {
        faults |= net_fault_no_tunnel_key;
    }
    return oar::Health{.state = faults != 0 ? oar::HealthState::degraded : oar::HealthState::ok,
                       .fault_code = faults,
                       .uptime_seconds = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                           secs, std::numeric_limits<std::uint32_t>::max()))};
}

auto NetRole::set_tunnel_key(const oar::SetTunnelKey& request) -> oar::Status {
    if (!_tunnel) {
        return oar::Status::unsupported;
    }
    // A grace makes it a rotation (fleet-scale-networking Requirement 1.3):
    // sessions under the old key run on until the grace ends.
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

auto NetRole::set_tunnel_peer(const oar::SetTunnelPeer& request) -> oar::Status {
    if (!_tunnel) {
        return oar::Status::unsupported;
    }
    if (request.vtep == _config.vtep) {
        return oar::Status::bad_request;  // a VTEP is never its own peer
    }
    if (!_tunnel->set_peer(request.vtep, request.public_key, request.psk)) {
        ++_counters.tunnel_keys_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto NetRole::remove_tunnel_peer(const oar::RemoveTunnelPeer& request) -> oar::Status {
    if (!_tunnel) {
        return oar::Status::unsupported;
    }
    return _tunnel->remove_peer(request.vtep) ? oar::Status::ok : oar::Status::failed;
}

auto NetRole::tunnel_peers(std::span<const std::byte> frame) -> oar::Status {
    if (!_peer_set) {
        return oar::Status::unsupported;
    }
    const auto r = _peer_set->apply(frame);
    if (accepted(r)) {
        if (!_edge_group) {
            _vtep->set_extra_peers(current_edges());
            refresh_edges();
        }
        return oar::Status::ok;
    }
    return r == PeersResult::unsupported ? oar::Status::unsupported : oar::Status::failed;
}

auto NetRole::vtep_credential(std::span<const std::byte> frame) -> oar::Status {
    if (!_credentials) {
        return oar::Status::unsupported;
    }
    const auto key = _tunnel->public_key();
    if (!key) {
        ++_counters.credentials_refused;
        return oar::Status::failed;  // no key yet: nothing to certify
    }
    if (!accepted(_credentials->install_own(frame, *key))) {
        ++_counters.credentials_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto NetRole::frame_notice(std::span<const std::byte> notice) -> oar::Status {
    return _bulk.notice(notice);
}

auto NetRole::vpc_stream(std::span<const std::byte> frame) -> oar::Status {
    auto stream = proto::decode_vpc_stream(frame);
    if (!stream) {
        ++_counters.stream_undecodable;
        return oar::Status::failed;
    }
    if (!_verifier(proto::vpc_stream_signed_bytes(frame), stream->signature, stream->key_id)) {
        ++_counters.stream_bad_signature;
        return oar::Status::failed;
    }
    if (const auto left = _left_streams.find(stream->vni); left != _left_streams.end()) {
        // Moved back to frames: only a newer snapshot may take the VNI
        // again. Deltas wait for it (none could apply before it, and held
        // ones would raise need_snapshot for a VNI the controller serves
        // with frames).
        const LeftStream& l = left->second;
        const bool newer_snapshot = stream->kind == proto::StreamKind::snapshot &&
                                    stream->incarnation == l.incarnation &&
                                    stream->to_sequence > l.sequence;
        if (stream->incarnation <= l.incarnation && !newer_snapshot) {
            ++_counters.stream_stale_for_frames;
            return oar::Status::failed;
        }
    }
    ++_counters.stream_frames;
    const auto submitted =
        _streams.submit(*stream, _config.clock ? _config.clock() : VtepClock::now());
    if (!_bulk.pending().empty()) {
        _bulk.prune();  // a frame sent inline may stand in for a notice
    }
    switch (submitted) {
        case StreamSubmit::part_stored:
        case StreamSubmit::snapshot_applied:
        case StreamSubmit::snapshot_stale:
        case StreamSubmit::delta_applied:
        case StreamSubmit::delta_replay:
        case StreamSubmit::delta_held:
            return oar::Status::ok;
        case StreamSubmit::delta_dropped:
        case StreamSubmit::refused:
        case StreamSubmit::part_mismatch:
        case StreamSubmit::stale_incarnation:
            return oar::Status::failed;
    }
    return oar::Status::failed;
}

auto NetRole::wipe_stream(std::uint32_t vni) -> void {
    // A newer incarnation reuses the VNI (Requirement 4.4): nothing of the
    // old VPC may answer for the new one while its snapshot is on the way.
    ++_counters.stream_wipes;
    clear_stream(vni);
}

auto NetRole::frame_mode(std::uint32_t vni, std::uint64_t version, std::uint64_t applied) -> bool {
    if (_mappings.snapshot()->stream(vni) == nullptr) {
        return true;
    }
    if (version <= applied) {
        ++_counters.frame_for_stream_vni;  // older than the frames the stream replaced
        return false;
    }
    // Back to frames (Requirement 5.6). The frame's own kind applies next;
    // the others follow as the controller re-sends them.
    if (const auto status = _streams.status(vni); status) {
        _left_streams.insert_or_assign(
            vni, LeftStream{.incarnation = status->incarnation, .sequence = status->sequence});
    }
    _streams.forget(vni);
    clear_stream(vni);
    ++_counters.vnis_to_frames;
    return true;
}

auto NetRole::clear_stream(std::uint32_t vni) -> void {
    _lookups.forget(vni);
    _mappings.publish_stream(vni, nullptr, {}, true);
    _vswitch->clear_vpc_config(vni);
    _vswitch->set_security_members(vni, nullptr);
    static_cast<void>(_vswitch->set_security_policy(vni, nullptr));
    static_cast<void>(_vswitch->set_subnet_group_policies(vni, {}));
    static_cast<void>(_vswitch->set_group_members(vni, GroupMembers{}));
}

auto NetRole::stream_locals(const VniState& state) const -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> out;
    for (const auto& s : _slots) {
        if (!s.nic) {
            continue;
        }
        const StreamNic* const n = state.nic(s.nic->value);
        if (n != nullptr && n->owner_vtep == _config.vtep) {
            out.push_back(n->nic_id);
        }
    }
    std::ranges::sort(out);
    return out;
}

auto NetRole::check_stream(const StreamChange& c) -> std::expected<void, StreamRefusal> {
    if (!_mappings.check_stream(*c.next, c.nics, c.whole)) {
        return std::unexpected(StreamRefusal::nic_in_other_vni);
    }
    // The role-wide NIC budget (Requirement 5.5): the VNI's NICs now (its
    // stream's, and its frames' when a snapshot replaces them) give way to
    // the change's.
    const auto snap = _mappings.snapshot();
    std::size_t leaving = c.previous ? c.previous->nic_count() : 0;
    if (c.whole) {
        leaving += snap->entries(c.vni).size();
    }
    // Cached lookup entries have their own budget.
    leaving += _lookups.size();
    if (c.next->nic_count() > leaving &&
        snap->nic_count() - leaving + c.next->nic_count() > _config.budgets.nic_entries) {
        ++_counters.stream_over_budget;
        return std::unexpected(StreamRefusal::over_budget);
    }
    // The security engine's own checks, against the state being published:
    // every local NIC's groups listed, within the rule cap (vpc-security-
    // groups Requirement 5.5).
    if ((c.types & (touched_security_types | touched_bit(proto::StreamRecordType::membership) |
                    touched_bit(proto::StreamRecordType::nic_binding))) != 0) {
        const auto policy = c.next->security_policy();
        if (!security::SecurityEngine::check_members(*policy, *c.next, stream_locals(*c.next))) {
            ++_counters.stream_security_refused;
            return std::unexpected(StreamRefusal::missing_reference);
        }
    }
    return {};
}

auto NetRole::publish_stream(const StreamChange& c) -> void {
    using T = proto::StreamRecordType;
    // A frame VNI's first stream state moves it to stream (task 8): the
    // mapping swaps the entries in one snapshot, and the whole change
    // below replaces every derived frame the VSwitch held.
    const bool from_frames = c.previous == nullptr && _mappings.snapshot()->version(c.vni) != 0;
    // A lookup VNI is published as its stream state with its cached
    // answers on top (task 13); the cache drops those the change touched.
    const LookupPublish view = _lookups.on_stream(c);
    _mappings.publish_stream(c.vni, view.state, view.nics, view.whole);
    _left_streams.erase(c.vni);
    if (from_frames) {
        ++_counters.vnis_to_stream;
    }
    if (_guest_addresses.erase(c.vni) != 0) {
        // Stream addresses are read from the VniState; drop the frames'.
        static_cast<void>(_vswitch->set_neighbors({.vni = c.vni, .ipv4 = {}, .ipv6 = {}}));
    }
    if ((c.types & touched_config_types) != 0) {
        if (const auto config = c.next->vpc_config(_config.server_id);
            !config || !_vswitch->set_vpc_config(c.vni, *config)) {
            ++_counters.stream_config_rejected;
        }
    }
    if ((c.types & touched_bit(T::membership)) != 0 || view.state != c.next) {
        _vswitch->set_security_members(c.vni, view.state);
    }
    if ((c.types & touched_security_types) != 0 || c.previous == nullptr) {
        if (!_vswitch->set_security_policy(c.vni, c.next->security_policy())) {
            ++_counters.stream_security_refused;  // checked first: unreachable
        }
    }
    if ((c.types & touched_bit(T::group_policy)) != 0) {
        if (!_vswitch->set_subnet_group_policies(c.vni, c.next->group_policies())) {
            ++_counters.stream_group_rejected;
        }
    }
    if ((c.types & touched_bit(T::group_member_list)) != 0) {
        if (!_vswitch->set_group_members(c.vni, c.next->group_members())) {
            ++_counters.stream_group_rejected;
        }
    }
    // Packets held for a destination the change now places go on.
    if (_lookups.held_count() != 0) {
        reinject(_lookups.release(c.vni, *view.state));
    }
}

auto NetRole::wall_ms() const -> std::uint64_t {
    if (_config.wall_ms) {
        return _config.wall_ms();
    }
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

auto NetRole::hold_lookup(const LookupMiss& miss, HeldPacket packet) -> bool {
    if (_reinjecting) {
        return false;  // answered and still unplaced: dropped where it missed
    }
    if (!_lookup_worker) {
        ++_counters.no_lookup;
        return false;
    }
    const auto now = _config.clock ? _config.clock() : VtepClock::now();
    const LookupDestination d{.vni = miss.vni, .query = miss.query};
    if (_lookups.negative(d, now)) {
        ++_counters.lookup_negative_hits;
        return false;
    }
    const auto stream = _streams.state(miss.vni);
    if (!stream) {
        return false;
    }
    switch (_lookups.hold(d, std::move(packet), now)) {
        case LookupCache::Hold::first:
            if (!_lookup_worker->submit(
                    {.vni = miss.vni, .incarnation = stream->incarnation(), .query = miss.query})) {
                ++_counters.lookup_submit_refused;
                static_cast<void>(_lookups.drop(d));
                return false;
            }
            ++_counters.lookups_asked;
            return true;
        case LookupCache::Hold::joined:
            return true;
        case LookupCache::Hold::dropped:
            break;  // lookup_queue_drop
    }
    return false;
}

auto NetRole::take_lookups() -> void {
    const auto now = _config.clock ? _config.clock() : VtepClock::now();
    for (auto& r : _lookup_worker->take()) {
        const LookupDestination d{.vni = r.request.vni, .query = r.request.query};
        if (!r.answer) {
            ++_counters.lookups_failed;
            static_cast<void>(_lookups.drop(d));
            continue;
        }
        const auto entry = proto::decode_lookup_entry(*r.answer);
        if (!entry) {
            ++_counters.lookups_undecodable;
            static_cast<void>(_lookups.drop(d));
            continue;
        }
        // The store and the path are not trusted: the controller's
        // signature, and the answer to the question asked.
        if (!_verifier(proto::lookup_entry_signed_bytes(*r.answer), entry->signature,
                       entry->key_id)) {
            ++_counters.lookups_bad_signature;
            static_cast<void>(_lookups.drop(d));
            continue;
        }
        if (entry->vni != r.request.vni || entry->incarnation != r.request.incarnation ||
            entry->query != r.request.query) {
            ++_counters.lookups_wrong_answer;
            static_cast<void>(_lookups.drop(d));
            continue;
        }
        ++_counters.lookups_answered;
        // NIC IDs are region-unique: one mapped in another VNI here is a
        // conflict, as a stream's would be.
        if (!entry->negative()) {
            const auto other = _mappings.snapshot()->lookup(
                geneve::NicId{proto::detail::stream_le64(entry->records.front().body, 0)});
            if (other && other->vni != entry->vni) {
                ++_counters.lookups_refused.at(static_cast<std::size_t>(LookupRefusal::conflict));
                static_cast<void>(_lookups.drop(d));
                continue;
            }
        }
        auto published = _lookups.accept(*entry, _streams.state(d.vni), now, wall_ms());
        if (!published) {
            ++_counters.lookups_refused.at(static_cast<std::size_t>(published.error()));
            if (published.error() != LookupRefusal::held) {
                static_cast<void>(_lookups.drop(d));
                continue;
            }
        } else {
            for (const auto& p : *published) {
                publish_lookup(p);
            }
        }
        // The packets waiting on this question go on: placed now, or (a
        // negative answer) dropped where they missed.
        if (const auto state = _mappings.snapshot()->stream_ptr(d.vni); state) {
            reinject(_lookups.release(d.vni, *state, d.query));
        } else {
            static_cast<void>(_lookups.drop(d));
        }
    }
}

auto NetRole::publish_lookup(const LookupPublish& p) -> void {
    _mappings.publish_stream(p.vni, p.state, p.nics, p.whole);
    _vswitch->set_security_members(p.vni, p.state);
}

auto NetRole::reinject(std::vector<HeldPacket> packets) -> void {
    _reinjecting = true;
    for (const HeldPacket& p : packets) {
        ++_counters.lookups_released;
        if (p.receive) {
            static_cast<void>(_vswitch->receive(p.packet(), p.outer_src));
        } else {
            _vswitch->transmit({.source = p.source, .frame = p.frame});
        }
    }
    _reinjecting = false;
}

auto NetRole::set_bulk_tls(const tls::Config& config) -> void {
    const auto failed = _counters.bulk_setup_failed;
    _bulk.set_tls(config);
    // A certificate the channel refused is not tried on the lookups too.
    if (_counters.bulk_setup_failed == failed && _lookup_source != nullptr &&
        !_lookup_source->set_config(config)) {
        ++_counters.bulk_setup_failed;  // keeps the certificate it had
    }
}

auto NetRole::set_bulk_channel(BulkFetchConfig config) -> void {
    _bulk.set_config(std::move(config));
}

auto NetRole::start_lookups() -> void {
    if (_lookup_worker || !_bulk.tls() || !_bulk.config()) {
        return;  // a worker the caller supplied, or no channel yet
    }
    // Lookups ask the same stores on a connection of their own.
    auto source = TlsFrameSource::create(*_bulk.tls());
    if (!source) {
        ++_counters.bulk_setup_failed;
        return;
    }
    auto* raw = source->get();
    auto worker = LookupWorker::create(
        std::move(*source), LookupClientConfig{.endpoints = _bulk.config()->endpoints,
                                               .attempts = 2,
                                               .attempt_timeout = std::chrono::milliseconds{500}});
    if (!worker) {
        ++_counters.bulk_setup_failed;
        return;
    }
    _lookup_worker = std::move(*worker);
    _lookup_source = raw;
}

auto NetRole::set_bulk_worker(std::unique_ptr<BulkWorker> worker,
                              std::chrono::milliseconds probe_interval) -> void {
    _bulk.set_worker(std::move(worker), probe_interval);
}

auto NetRole::notice_superseded(const proto::FrameNotice& n) const -> bool {
    if (n.kind != proto::FrameKind::vpc_stream) {
        return false;
    }
    const auto state = _streams.state(n.vni_or_scope);
    return state && state->sequence() >= n.sequence_or_version;
}

auto NetRole::bulk_poll_fds(std::vector<pollfd>& out) const -> void {
    _bulk.poll_fds(out);
    if (_lookup_worker) {
        out.push_back({.fd = _lookup_worker->fd(), .events = POLLIN, .revents = 0});
    }
}

auto NetRole::set_lookup_worker(std::unique_ptr<LookupWorker> worker) -> void {
    _lookup_source = nullptr;
    _lookup_worker = std::move(worker);
}

auto NetRole::take_fetched() -> std::vector<FetchResult> {
    return _bulk.take_fetched();
}

auto NetRole::cert_request() -> std::expected<oar::CertAnswer, oar::Status> {
    if (_enrollment == nullptr) {
        return std::unexpected(oar::Status::unsupported);
    }
    return _enrollment->answer();
}

auto NetRole::role_certificate(std::span<const std::byte> chain) -> oar::Status {
    return _enrollment == nullptr ? oar::Status::unsupported : _enrollment->install(chain);
}

auto NetRole::credential_revocations(std::span<const std::byte> frame) -> oar::Status {
    if (!_credentials) {
        return oar::Status::unsupported;
    }
    if (!accepted(_credentials->install_revocations(frame))) {
        ++_counters.credentials_refused;
        return oar::Status::failed;
    }
    return oar::Status::ok;
}

auto NetRole::receive(std::span<const std::byte> datagram, const Ipv6Address& outer_src,
                      VtepClock::time_point now) -> bool {
    Ipv6Address src = outer_src;
    if (_tunnel) {
        auto opened = _tunnel->receive(datagram, outer_src);
        if (!opened) {
            return false;  // a handshake message, a keepalive, or dropped and counted
        }
        datagram = opened->payload;
        src = opened->peer;
    }
    auto packet = _vtep->receive(datagram, src, now);
    if (!packet) {
        return false;
    }
    static_cast<void>(_vswitch->receive(*packet, src));
    return true;
}

auto NetRole::pump(DatagramEndpoint& endpoint, std::span<std::byte> buffer, std::size_t budget,
                   VtepClock::time_point now) -> std::size_t {
    return _tunnel ? net::pump(endpoint, *_tunnel, *_vtep, *_vswitch, buffer, budget, now)
                   : net::pump(endpoint, *_vtep, *_vswitch, buffer, budget, now);
}

auto NetRole::poll() -> bool {
    bool more = false;
    _bulk.poll();
    if (_lookup_worker) {
        take_lookups();
    }
    for (auto& s : _slots) {
        if (s.port != nullptr) {
            more = s.port->pump(*_vswitch, s.nic, guest_port_budget) == guest_port_budget || more;
            continue;
        }
        more = s.function->pci().poll() || more;
    }
    if (_st_tap) {
        more = _st_tap->poll(storage_budget) || more;
    }
    if (_md_tap) {
        // The kernel's replies first, then the connections they feed.
        more = _md_tap->poll(metadata_budget) || more;
        _md_server->run_once(_config.clock(), std::chrono::milliseconds::zero());
    }
    // Last: whatever the underlay, the ports and the metadata service
    // delivered this pass goes out together.
    for (auto& s : _slots) {
        if (s.port != nullptr) {
            s.port->flush();
        }
    }
    return more;
}

auto NetRole::tick(VtepClock::time_point now) -> VtepClock::time_point {
    auto next = _vtep->tick(now);
    if (_tunnel) {
        next = std::min(next, _tunnel->tick());
    }
    // The vswitch's timers: periodic router advertisements, multicast
    // queries and stale joins, and the security flow table's expiry
    // wheel. It reads its own clock and runs whatever is due; flow
    // timeouts are whole seconds, so once a second is often enough.
    _vswitch->poll();
    static_cast<void>(_streams.tick(now));
    _bulk.probe(now);
    next = std::min(next, now + vswitch_poll_interval);
    for (const auto& p : _lookups.expire(now)) {
        publish_lookup(p);
    }
    static_cast<void>(_lookups.expire_held(now));
    if (const auto due = _lookups.next_deadline(); due) {
        next = std::min(next, *due);
    }
    track_mtu(now);
    refresh_edges();
    return next;
}

auto NetRole::edge_group(std::span<const std::byte> frame) -> oar::Status {
    auto g = proto::decode_edge_group(frame);
    if (!g) {
        ++_counters.edge_group_undecodable;
        return oar::Status::failed;
    }
    if (!_verifier(proto::edge_group_signed_bytes(frame), g->signature, g->key_id)) {
        ++_counters.edge_group_bad_signature;
        return oar::Status::failed;
    }
    // Another group, sent to an edge server for forward mode (task 15):
    // not this server's edge peers.
    if ((g->flags & proto::edge_group_flag_peer) != 0) {
        ++_counters.edge_group_peer_ignored;
        return oar::Status::ok;
    }
    if (_edge_group && _edge_group->group_id == g->group_id &&
        g->group_version <= _edge_group->group_version) {
        ++_counters.edge_group_redelivered;
        return oar::Status::ok;
    }
    _edge_group = std::move(*g);
    ++_counters.edge_group_applied;
    _vtep->set_extra_peers(current_edges());
    refresh_edges();
    return oar::Status::ok;
}

auto NetRole::current_edges() const -> std::vector<Ipv6Address> {
    // The edge group's roles once the server has one (Requirement 8.1),
    // else the peers TunnelPeers flags edge. Both sorted by address.
    std::vector<Ipv6Address> edges;
    if (_edge_group) {
        edges.reserve(_edge_group->roles.size());
        for (const auto& r : _edge_group->roles) {
            edges.push_back(r.vtep);
        }
    } else if (_peer_set) {
        const auto flagged = _peer_set->edges();
        edges.assign(flagged.begin(), flagged.end());
    }
    return edges;
}

auto NetRole::refresh_edges() -> void {
    if (!_edge_group && !_peer_set) {
        return;
    }
    const auto edges = current_edges();
    std::vector<Ipv6Address> healthy;
    healthy.reserve(edges.size());
    const auto peers = _vtep->peers();  // sorted by address
    for (const Ipv6Address& e : edges) {
        const auto it = std::ranges::lower_bound(peers, e, {}, &PeerStatus::vtep);
        // Not yet a Vtep peer (before the next tick) or pending: healthy
        // until the tunnel says otherwise.
        if (it == peers.end() || it->vtep != e || it->state != PeerState::down) {
            healthy.push_back(e);
        }
    }
    if (!std::ranges::equal(edges, _vswitch->edges()) || healthy != _vswitch->healthy_edges()) {
        _vswitch->set_edges(edges, std::move(healthy));
    }
}

auto NetRole::track_mtu(VtepClock::time_point now) -> void {
    _last_tick = now;
    std::map<Ipv6Address, VtepClock::time_point> unproven;
    for (const auto& p : _vtep->peers()) {
        if (p.state == PeerState::up && !p.mtu_ok) {
            const auto it = _mtu_unproven.find(p.vtep);
            unproven.emplace(p.vtep, it == _mtu_unproven.end() ? now : it->second);
        }
    }
    _mtu_unproven = std::move(unproven);
}

}  // namespace ak::oar::net
