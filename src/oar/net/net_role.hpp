// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// NetRole: the network data-plane role as helm sees it over the sideband
// (.kiro/specs/oar-net-data-plane/ Requirement 8, tasks 9 and 11; helm
// design "OarLink"). It owns one VTEP's whole data path, the MappingTable,
// the VSwitch, the Vtep, and a fixed set of virtio-net functions, and helm
// drives it with OarLink requests:
//
//   function_inventory  role net, this VTEP's underlay address, every
//                       function as a nic_vf
//   prepare_function    give a function helm's NIC ID and MAC (the MTU is
//                       the role's own, from its MTU plan) and connect it
//                       to the VSwitch (Requirement 8.1)
//   clean_function      disconnect it and put back its placeholder identity:
//                       queues and state are cleared (Requirement 8.2)
//   map_update          decode the controller's frame, check that it names
//                       this server and that its signature verifies, then
//                       apply it to the MappingTable and hand its guest
//                       addresses to the VSwitch's ARP/ND proxy
//   set_tunnel_key      the role's WireGuard private key, from helm's
//                       TunnelKeyring (Requirement 5.2)
//   tunnel_peers        the controller's signed TunnelPeers frame for this
//                       VTEP, checked and installed by a TunnelPeerSet
//   set_tunnel_peer,    a peer and pre-shared key set (or removed) by helm
//   remove_tunnel_peer  directly
//   health              ok, or degraded with fault_code bits saying why: a
//                       peer VTEP is down, a peer has not proved a full-size
//                       path (mtu_ok), or the tunnel has no key yet
//   vpc_config          decode the controller's VpcConfig frame, check it
//                       like a map_update, and set the VNI's gateway and
//                       DHCP configuration in the VSwitch (Requirement 12.1,
//                       task 20)
//   group_policy        decode the controller's GroupPolicy frame, check it
//                       like a map_update, and set the VNI's policy in the
//                       VSwitch (Requirement 10.2, task 13)
//   group_usage         page through the VSwitch's per-NIC group meters
//                       (Requirement 10.6), final readings of detached NICs
//                       included
//   group_members       decode the controller's GroupMembers frame, check
//                       it like a map_update, and set the VNI's per-group
//                       VTEP lists in the VSwitch (Requirement 10.5, task 14)
//   group_membership    page through the VSwitch's snooped joins, or answer
//                       unchanged when helm already has this generation
//   security_policy     decode the controller's SecurityPolicy frame, check
//                       it like a map_update, and set the VNI's security
//                       groups in the VSwitch (vpc-security-groups task 6)
//   security_usage      page through the VSwitch's per-NIC security meters
//                       like group_usage (vpc-security-groups task 9)
//   nat_usage           page through the VSwitch's per-NAT-gateway meters
//                       (helm::oar::NatUsagePager), with an epoch drawn when
//                       the role starts (vpc-internet-gateways task 8)
//   instance_metadata   verify the controller's InstanceMetadata frame and
//                       keep it for its NIC (MetadataStore, Requirement 13.4,
//                       task 21); clean_function drops the NIC's record
//   instance_secrets    keep a standing instance's secrets, opened by helm,
//                       for its NIC and serve them under
//                       /latest/instance-secrets/ (cold-start Requirement
//                       5.4); clean_function wipes them with the record
//   storage_login       keep a guest's login to one of its NVMe/TCP or iSCSI
//                       attachments, from helm, for its NIC and serve it
//                       under /latest/storage-logins/ (storage-vm-nvme task
//                       17); clean_function wipes them with the record
//   vpc_stream          decode the controller's VpcStream frame (a snapshot
//                       part or a delta), verify it like a map_update (it
//                       names no server: one frame serves every server of
//                       the VPC) and hand it to the StreamApplier, which
//                       publishes the VNI's VniState to the MappingTable and
//                       the VSwitch (fleet-scale-networking task 6); frames
//                       fetched over the bulk channel go the same way
//
// Volume keys and volumes are not the network role's: deliver_key, drop_key
// and the volume requests answer unsupported.
//
// The tunnel (Requirement 5, task 10). With NetRoleConfig::tunnel set the
// role runs a Tunnel between the Vtep and the underlay: every Geneve
// payload leaves as a WireGuard transport message, and receive() (or
// pump()) authenticates every datagram before Geneve decode. Until helm
// delivers the private key and the controller's peers arrive, nothing
// crosses the underlay; the Vtep's keepalives start the handshakes as soon
// as both are there. Without it (rigs and tests with no tunnel, planned
// with tunnel overhead 0) Geneve goes to the underlay in the clear.
//
// MTU (Requirement 6, task 11). Every peer that is up must show mtu_ok
// (one of its full-size MTU probes arrived) within mtu_grace of coming up,
// otherwise health reports net_fault_mtu: keepalives get through but
// full-size frames would not, which is a misconfigured underlay helm
// should hear about rather than a silent black hole.
//
// Guest ports (dpu-profiles Requirement 6, task 7, guest_port.hpp). On a
// BlueField-2 card a guest NIC is a host function whose representor the
// role reads as a netdev, not a virtio-net function it serves. The role's
// functions are then its transports' virtio-net functions first and its
// guest ports after them, numbered on; helm sees nic_vf functions either
// way. prepare_function sets the host function's MAC from the card
// (GuestFunctionControl) before the port joins the VSwitch, and
// clean_function detaches it and sets the placeholder MAC back; create()
// sets every port's placeholder MAC first, so nothing a previous run left
// on a function survives a restart. Frames from a port that is not
// attached are dropped before the VSwitch.
//
// Functions are created once, on their transports, and live as long as the
// role, because the client (L0 QEMU in harbor) attaches at boot. Between
// attachments a function carries a placeholder identity that is never
// connected to the VSwitch, so whatever a stray driver transmits is a
// dead-VPC drop and nothing is delivered to it. Every attachment starts
// with VirtioNetFunction::reassign, which resets the function first, so
// nothing from one tenant reaches the next.
//
// The NIC's VNI comes from helm in prepare_function, but forwarding never
// uses it: the VSwitch takes the VNI from the mappings, so a NIC whose
// mapping has not arrived yet (or has been withdrawn) is in the dead VPC
// whatever helm said at attach time.
//
// map_update: helm forwards the frame unmodified and verifies nothing
// (controller-interface design, "helm"), so the role is where the
// signature is checked, by a MapVerifier holding the controller's keys.
// Re-delivery of the version already applied for a VNI (helm resends after
// a sideband reconnect) answers ok without touching the table; an older
// version, a frame for another server, a bad signature or a mapping the
// table refuses answers failed and leaves the table unchanged. The guest
// addresses in the same frame replace the VSwitch's neighbor table for the
// VNI once the mapping is applied: they feed the ARP/ND proxy and the IP
// source and destination checks, so a VNI's addresses always match its
// signed mapping.
//
// vpc_config is checked the same way and by the same verifier: the frame
// must name this server and verify under a controller key. Each VNI keeps
// the version last applied; re-delivery of that version answers ok without
// touching the VSwitch (helm resends every kept config when the sideband
// reopens), an older one answers failed. A frame the VSwitch refuses
// leaves the previous config in place: a config is never half applied.
//
// group_policy is checked the same way and by the same verifier: the frame
// must name this server and verify under a controller key. Each VNI keeps
// the version last applied; re-delivery of that version answers ok without
// touching the VSwitch (helm replays every kept policy when the sideband
// reopens), an older one answers failed. A frame that cannot be applied
// leaves the VNI's previous policy in place, so a VNI never falls open.
//
// group_members is checked the same way: this server, a controller
// signature, then the version per VNI (the version applied answers ok
// untouched, an older one fails, and lists the VSwitch refuses leave the
// previous ones in place). The GroupPolicy's max_groups_per_nic reaches
// the VSwitch with the rest of the policy.
//
// vpc_stream: a VNI described by a stream has no MapUpdate, VpcConfig,
// SecurityPolicy, GroupPolicy or GroupMembers. Its NICs are looked up in
// the published VniState through the MappingTable, the ARP/ND proxy and
// the IP checks read its addresses, and the security engine reads its
// memberships; the VpcConfig, the security groups and rules, and the
// group policies and lists are compiled from its records and set in the
// VSwitch only when a change touches their record types. A change is
// published only when it passes StreamApplier's checks and the role's:
// no NIC of it mapped in another VNI, and every attached local NIC's
// groups listed and within the rule cap.
//
// A VNI is in frames mode or stream mode (task 8, Requirement 5.6). The
// first stream snapshot published for a frame VNI moves it to stream:
// the snapshot replaces the MapUpdate entries in one mapping snapshot
// and its derived VpcConfig, policies and lists replace the frames'.
// The frame versions applied are kept, and a per-VPC frame (MapUpdate,
// VpcConfig, SecurityPolicy, GroupPolicy, GroupMembers) for a stream VNI
// with a version above its kind's moves the VNI back: the stream state
// is wiped and forgotten and the frame applies as on a frame VNI. A
// frame at or below that version is refused (frame_for_stream_vni). Once
// back, the VNI takes only a stream snapshot past where its stream was
// left (or a newer incarnation's frames); older snapshots and every delta
// are refused (stream_stale_for_frames). So neither a late frame nor a
// late stream frame flips the VNI. The controller sends every frame kind
// anew when it moves a VNI back. The frame's cell_scope is not checked here: the
// signature's key already says which cells may sign for this role
// (hull/cell_keys.hpp).
//
// security_policy is checked the same way: this server, a controller
// signature, then the version per VNI (the version applied answers ok
// untouched, an older one fails). The VSwitch refuses the whole frame when
// a NIC attached here and mapped in the VNI is in a group whose rules the
// frame does not carry, or holds more rules than a NIC may, and the
// previous policy stays (vpc-security-groups Requirement 5.5). A member
// entry for a NIC this VTEP has not mapped yet is kept and used once the
// mapping names it, so mapping and policy may arrive in either order
// (Requirement 5.6). Whether a NIC is filtered at all is its mapping
// entry's enforcement bit (Requirement 6), never the policy's presence.
//
// group_membership serves helm::oar::MembershipPager pages over
// VSwitch::memberships(). The generation is the low 32 bits of
// VSwitch::membership_changes(), so helm asking with the generation it
// last read gets one small "unchanged" answer until a join or leave.
//
// group_usage serves helm::oar::UsagePager pages over VSwitch::group_usage().
// Each entry carries the VNI helm named in prepare_function for that NIC:
// the meter is billed to the attachment helm made, and a detached NIC's
// mapping may already be gone. The VNI is kept until a snapshot has taken
// the NIC's final reading. security_usage does the same over
// VSwitch::security_usage(), with its own pager and VNI map.
//
// Not thread-safe: the sideband, the transports and the underlay share one
// thread, as the VSwitch and Vtep require.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "helm/oar_link.hpp"
#include "helm/role_enrollment.hpp"
#include "oar/net/bulk_channel.hpp"
#include "oar/net/bulk_fetch.hpp"
#include "oar/net/guest_port.hpp"
#include "oar/net/mapping_table.hpp"
#include "oar/net/metadata_server.hpp"
#include "oar/net/metadata_store.hpp"
#include "oar/net/metadata_tap.hpp"
#include "oar/net/mtu.hpp"
#include "oar/net/tunnel.hpp"
#include "oar/net/credentials.hpp"
#include "oar/net/lookup_cache.hpp"
#include "oar/net/lookup_client.hpp"
#include "oar/net/storage_vm_target.hpp"
#include "oar/net/stream_applier.hpp"
#include "oar/net/tunnel_peers.hpp"
#include "oar/net/udp_endpoint.hpp"
#include "oar/net/virtio_net.hpp"
#include "oar/net/vswitch.hpp"
#include "oar/net/vtep.hpp"
#include "proto/edge_group.hpp"
#include "proto/frame_notice.hpp"

namespace ak::oar::net {

inline constexpr std::size_t map_signature_size = 64;
static_assert(map_signature_size == frame_signature_size);

// health's fault_code bits for a network role (HealthState::degraded when
// any is set).
inline constexpr std::uint16_t net_fault_peer_down = 0x0001;  // a peer VTEP stopped answering
inline constexpr std::uint16_t net_fault_mtu = 0x0002;  // an up peer has not shown mtu_ok in time
inline constexpr std::uint16_t net_fault_no_tunnel_key = 0x0004;  // helm has not keyed the tunnel

// Checks a MapUpdate signature: Ed25519 over `signed_bytes` under the
// controller key `key_id`. True only if it verifies.
using MapVerifier = std::function<bool(std::span<const std::byte> signed_bytes,
                                       std::span<const std::byte, map_signature_size> signature,
                                       std::uint16_t key_id)>;

// One PCI function's transport, as the role drives it.
class NetTransport {
public:
    NetTransport() = default;
    NetTransport(const NetTransport&) = delete;
    auto operator=(const NetTransport&) -> NetTransport& = delete;
    NetTransport(NetTransport&&) = delete;
    auto operator=(NetTransport&&) -> NetTransport& = delete;
    virtual ~NetTransport() = default;

    [[nodiscard]] virtual auto memory() -> const virtio::GuestMemory& = 0;
    [[nodiscard]] virtual auto interrupts() -> virtio::InterruptSink& = 0;
    // Serves `function` for the life of the role.
    [[nodiscard]] virtual auto bind(virtio::PciFunction& function)
        -> std::expected<void, std::string> = 0;
};

struct NetRoleConfig {
    using Clock = std::chrono::steady_clock;

    Ipv6Address vtep{};          // this VTEP's underlay address
    std::uint64_t server_id{0};  // map_updates must name this server; non-zero
    // This board's byte in its functions' placeholder MACs: ak-oar-net
    // passes its sideband EID, which is unique among a server's boards, so
    // two network roles in one server never show the host the same MAC
    // (a host with a NIC driver, harbor's L1 among them, refuses
    // duplicates). 0xFF, never an EID, is the single-board default.
    std::uint8_t placeholder_board{0xFF};
    MtuPlan mtu{};  // from plan_mtu(); sets every guest MTU and the Vtep's limit
    std::uint16_t queue_size{256};
    std::size_t tx_budget{256};
    // Keepalive and probe timing. max_payload is taken from `mtu`.
    VtepConfig vtep_config{};
    // WireGuard between the Vtep and the underlay; empty runs without one.
    // peer_port is taken from vtep_config. Needs an MTU plan with at least
    // wireguard_overhead of tunnel overhead.
    std::optional<TunnelConfig> tunnel;
    // How long a peer may be up without mtu_ok before health says so.
    // Zero: two probe intervals (the first probe to a new peer goes out
    // before its tunnel session exists, so it is usually lost).
    std::chrono::milliseconds mtu_grace{0};
    // Empty: steady_clock::now (health's uptime).
    std::function<Clock::time_point()> clock;
    // The metadata service (Requirement 13.4, task 21.5), owned by the role
    // from create(): a TUN from open_metadata_tun() (in tests, any
    // descriptor that passes one IP packet per read and write) and a
    // listening socket from open_metadata_listener() (-1: none). Absent:
    // intercepted metadata packets are dropped and counted.
    struct Metadata {
        int tun_fd{-1};
        int listen_fd{-1};
    };
    std::optional<Metadata> metadata;
    // The storage target (dpu-profiles task 8): a TUN from
    // open_storage_tun(), owned by the role from create(), or -1 for none
    // (intercepted storage packets are then dropped and counted). Which
    // NIC reaches which port is set_storage_access()'s.
    int storage_tun_fd{-1};
    // Or, on a kvm host, the storage VM that serves the target
    // (storage-vm-nvme task 17, storage_vm_target.hpp): the gateway MAC
    // it sees guests behind and its function's own MAC. The caller
    // attaches that function and routes its frames through
    // storage_vm_target()->from_storage_vm(). Not with storage_tun_fd.
    struct StorageVm {
        MacAddress gateway{};
        MacAddress function{};
    };
    std::optional<StorageVm> storage_vm{};
    // The security groups' flow table: the role's flow budget and the
    // flow limit of NICs whose tracking entry names none
    // (vpc-security-groups Requirement 4.1; task 10 sizes the budget per
    // board class).
    security::FlowTableConfig flows{};
    // Role-wide budgets (fleet-scale-networking Requirement 5.5, task 9),
    // reported in stream_status and the inventory. nic_entries counts
    // every NIC mapped here, frame and stream VNIs alike; a change that
    // would pass it is refused whole. held_deltas caps the stream deltas
    // held for gaps across every VNI.
    struct Budgets {
        std::size_t nic_entries{1'048'576};
        std::size_t held_deltas{4096};
    };
    Budgets budgets{};
    // Lookup VNIs (task 13): the cache's budget (its `entries`, reported as
    // the lookup cache budget, apart from nic_entries), lifetimes and the
    // bounds on held packets.
    LookupCacheConfig lookups{};
    // Unix milliseconds, for a lookup answer's not_after. Empty:
    // system_clock.
    std::function<std::uint64_t()> wall_ms{};
};

struct RoleCounters : BulkChannelCounters {
    // VpcConfig frames (task 20), counted like map_updates.
    std::uint64_t vpc_applied{0};
    std::uint64_t vpc_redelivered{0};
    std::uint64_t vpc_undecodable{0};
    std::uint64_t vpc_wrong_server{0};
    std::uint64_t vpc_bad_signature{0};
    std::uint64_t vpc_stale{0};     // older than the version applied for the VNI
    std::uint64_t vpc_rejected{0};  // the VSwitch refused it

    std::uint64_t map_applied{0};       // frames that changed the table
    std::uint64_t map_redelivered{0};   // the version already applied: ok, unchanged
    std::uint64_t map_undecodable{0};   // proto::decode_map_update refused it
    std::uint64_t map_wrong_server{0};  // for another server
    std::uint64_t map_bad_signature{0};
    std::uint64_t map_rejected{0};  // MappingTable refused it (stale version, bad entries)
    std::uint64_t map_neighbors_rejected{0};  // the VSwitch refused its proxy addresses
    // Guest addresses left out of a VNI's neighbor table because they lie
    // outside the owning NIC's subnet, or the NIC has no known subnet
    // (vpc-subnets-routing Requirement 2.6); counted once per rebuild.
    std::uint64_t map_addr_outside_subnet{0};
    std::uint64_t tunnel_keys_refused{0};  // set_tunnel_key / set_tunnel_peer the Tunnel refused
    // VTEP credentials and revocation lists the CredentialStore refused
    // (fleet-scale-networking task 2; its counters say why).
    std::uint64_t credentials_refused{0};
    // Frame notices and the bulk channel (tasks 11, 12, 12a) count in
    // BulkChannelCounters, the base.
    // GroupPolicy frames (task 13), counted like map_updates.
    std::uint64_t group_applied{0};
    std::uint64_t group_redelivered{0};
    std::uint64_t group_undecodable{0};
    std::uint64_t group_wrong_server{0};
    std::uint64_t group_bad_signature{0};
    std::uint64_t group_stale{0};        // older than the version applied for the VNI
    std::uint64_t group_rejected{0};     // the VSwitch refused the policy
    std::uint64_t usage_unknown_vni{0};  // a meter whose NIC helm never prepared here: skipped
    // GroupMembers frames (task 14), counted like map_updates.
    std::uint64_t members_applied{0};
    std::uint64_t members_redelivered{0};
    std::uint64_t members_undecodable{0};
    std::uint64_t members_wrong_server{0};
    std::uint64_t members_bad_signature{0};
    std::uint64_t members_stale{0};
    std::uint64_t members_rejected{0};  // the VSwitch refused the lists
    // SecurityPolicy frames (vpc-security-groups task 6), counted alike.
    std::uint64_t security_applied{0};
    std::uint64_t security_redelivered{0};
    std::uint64_t security_undecodable{0};
    std::uint64_t security_wrong_server{0};
    std::uint64_t security_bad_signature{0};
    std::uint64_t security_stale{0};
    std::uint64_t security_rejected{0};  // a local NIC's group missing or over the rule bound
    // VpcStream frames (fleet-scale-networking task 6): taken by the
    // StreamApplier (whose counters say what it did with them), refused
    // before it, or refused by the role's own checks on a change.
    std::uint64_t stream_frames{0};
    std::uint64_t stream_undecodable{0};
    std::uint64_t stream_bad_signature{0};
    std::uint64_t stream_stale_for_frames{0};  // a stream frame no newer than the stream left
    std::uint64_t frame_for_stream_vni{0};     // an old per-VPC frame for a stream VNI
    std::uint64_t vnis_to_stream{0};           // frame VNIs moved to their stream
    std::uint64_t vnis_to_frames{0};           // stream VNIs moved back to frames
    std::uint64_t map_over_budget{0};          // MapUpdates past the NIC budget
    std::uint64_t stream_over_budget{0};       // stream changes past the NIC budget
    std::uint64_t stream_security_refused{0};  // a local NIC's groups the rules cannot serve
    std::uint64_t stream_config_rejected{0};   // the VSwitch refused a checked config: a bug
    std::uint64_t stream_group_rejected{0};    // the VSwitch refused group policies or lists
    std::uint64_t stream_wipes{0};             // stream VNIs wiped for a newer incarnation
    // Lookups (task 13; the cache's own counters say what it kept, dropped
    // and held). Asked: a lookup went to the worker; submit_refused: its
    // queue was full (the packet dropped); no_lookup: a miss with no
    // lookup channel; negative_hits: a miss a cached negative answered.
    // An answer is undecodable, badly signed, for another question than
    // asked, or refused by the cache (by LookupRefusal); `failed`: every
    // store attempt failed. Released: held packets put back through the
    // VSwitch once their answer came.
    std::uint64_t lookups_asked{0};
    std::uint64_t lookups_answered{0};
    std::uint64_t lookups_failed{0};
    std::uint64_t lookup_submit_refused{0};
    std::uint64_t no_lookup{0};
    std::uint64_t lookup_negative_hits{0};
    std::uint64_t lookups_undecodable{0};
    std::uint64_t lookups_bad_signature{0};
    std::uint64_t lookups_wrong_answer{0};
    std::array<std::uint64_t, 6> lookups_refused{};  // by LookupRefusal
    std::uint64_t lookups_released{0};
    // EdgeGroup frames (task 14), counted like map_updates.
    std::uint64_t edge_group_applied{0};
    std::uint64_t edge_group_redelivered{0};  // no newer than the group held: ok
    std::uint64_t edge_group_undecodable{0};
    std::uint64_t edge_group_bad_signature{0};
    std::uint64_t edge_group_peer_ignored{0};  // flagged peer (task 15): for edge roles
};

// The identity a function carries between attachments: never in any
// mapping, never connected to the VSwitch. MAC 02:ff:ff:BB:FF:FF with BB
// the board (NetRoleConfig::placeholder_board) and FFFF the function.
[[nodiscard]] auto placeholder_identity(helm::oar::FunctionNumber fn, std::uint16_t mtu,
                                        std::uint8_t board = 0xFF) -> NicIdentity;

class NetRole final : public helm::OarHandler {
public:
    // One function per transport, numbered from 0 in order. `sender` is the
    // underlay (a UdpEndpoint in ak-oar-net); `observer` may be null. Every
    // transport, `sender` and `observer` must outlive the role. `verifier`
    // checks the controller's map_update and tunnel_peers signatures.
    //
    // `guest_ports` (each outliving the role) come after the transports'
    // functions, numbered on from transports.size().
    [[nodiscard]] static auto create(NetRoleConfig config,
                                     const std::vector<NetTransport*>& transports,
                                     MapVerifier verifier, DatagramSender& sender,
                                     PeerObserver* observer,
                                     const std::vector<GuestPort*>& guest_ports = {})
        -> std::expected<std::unique_ptr<NetRole>, std::string>;

    NetRole(const NetRole&) = delete;
    auto operator=(const NetRole&) -> NetRole& = delete;
    NetRole(NetRole&&) = delete;
    auto operator=(NetRole&&) -> NetRole& = delete;
    ~NetRole() override;

    // helm::OarHandler
    auto function_inventory() -> std::expected<helm::oar::Inventory, helm::oar::Status> override;
    auto prepare_function(const helm::oar::PrepareFunction& request) -> helm::oar::Status override;
    auto clean_function(const helm::oar::CleanFunction& request) -> helm::oar::Status override;
    auto held_functions()
        -> std::expected<std::vector<helm::oar::HeldFunction>, helm::oar::Status> override;
    auto deliver_key(const helm::oar::DeliverKey& request) -> helm::oar::Status override;
    auto drop_key(const helm::oar::DropKey& request) -> helm::oar::Status override;
    auto map_update(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto vpc_config(std::span<const std::byte> frame) -> helm::oar::Status override;

    auto health() -> std::expected<helm::oar::Health, helm::oar::Status> override;
    auto set_tunnel_key(const helm::oar::SetTunnelKey& request) -> helm::oar::Status override;
    auto set_tunnel_peer(const helm::oar::SetTunnelPeer& request) -> helm::oar::Status override;
    auto remove_tunnel_peer(const helm::oar::RemoveTunnelPeer& request)
        -> helm::oar::Status override;
    auto tunnel_peers(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto vtep_credential(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto credential_revocations(std::span<const std::byte> frame) -> helm::oar::Status override;
    // A frame to fetch over the bulk channel: decoded, then handed to the
    // bulk worker when the channel is up, or kept for OarLink delivery.
    auto frame_notice(std::span<const std::byte> notice) -> helm::oar::Status override;
    auto vpc_stream(std::span<const std::byte> frame) -> helm::oar::Status override;
    // The server's edge group (task 14): once one is held its roles are
    // this role's edge peers, in place of TunnelPeers' edge flag; a frame
    // for another group replaces it, one for the same group only when
    // newer.
    auto edge_group(std::span<const std::byte> frame) -> helm::oar::Status override;
    [[nodiscard]] auto current_edge_group() const noexcept
        -> const std::optional<proto::EdgeGroup>& {
        return _edge_group;
    }
    [[nodiscard]] auto streams() const noexcept -> const StreamApplier& { return _streams; }
    static constexpr std::size_t max_pending_notices = BulkChannel::max_pending_notices;
    // Notices whose frames must come over OarLink instead, oldest first:
    // those that arrived with no bulk channel, and those the fetcher gave
    // up on (at most max_pending_notices; the oldest goes first). The
    // controller learns of them through stream_status (task 12a), which
    // also reports the channel down, and sends their frames inline;
    // a vpc_stream notice is let go once its VNI's stream reaches its
    // sequence by any path.
    [[nodiscard]] auto pending_notices() const noexcept -> const std::deque<proto::FrameNotice>& {
        return _bulk.pending();
    }

    // The bulk channel (fleet-scale-networking task 12). The channel
    // starts once both its configuration (the frame stores, retry policy
    // and per-kind verify) and a role certificate (set_bulk_tls) are
    // present; a renewed certificate is used from the next connection.
    // Notices already pending when it starts are submitted at once.
    auto set_bulk_channel(BulkFetchConfig config) -> void;
    // Uses `worker` as the channel instead (tests, with a fake source),
    // probing it every `probe_interval` once it is counted down.
    auto set_bulk_worker(std::unique_ptr<BulkWorker> worker,
                         std::chrono::milliseconds probe_interval = std::chrono::seconds{60})
        -> void;
    [[nodiscard]] auto bulk_worker() noexcept -> BulkWorker* { return _bulk.worker(); }
    // Appends the bulk and lookup workers' eventfds, so the caller's poll
    // wakes for finished fetches and lookups; poll() then takes them.
    auto bulk_poll_fds(std::vector<pollfd>& out) const -> void;
    // Appends the guest ports' descriptors; poll() reads them.
    auto guest_poll_fds(std::vector<pollfd>& out) const -> void;
    // Lookup VNIs (task 13): the role asks `worker` (made with the bulk
    // channel's stores by start_bulk, or a test's) about destinations its
    // lookup VNIs do not hold, caches the verified answers and puts the
    // packets that waited back through the VSwitch. Without a worker a
    // lookup VNI's misses are dropped where they missed (no_lookup).
    auto set_lookup_worker(std::unique_ptr<LookupWorker> worker) -> void;
    [[nodiscard]] auto lookup_worker() noexcept -> LookupWorker* { return _lookup_worker.get(); }
    [[nodiscard]] auto lookups() const noexcept -> const LookupCache& { return _lookups; }
    // True while the channel is configured and its last fetch did not fall
    // back (stream_status' bulk flag): the controller sends notices only
    // then. A fallback counts it down until a fetch succeeds again, which
    // a probe of the last fallen-back notice tries every probe_interval;
    // the notices still needed then go to the channel again.
    [[nodiscard]] auto bulk_up() const noexcept -> bool { return _bulk.up(); }
    // Frames fetched and verified, oldest first, for the stream applier
    // (task 6); at most max_pending_notices are kept.
    [[nodiscard]] auto take_fetched() -> std::vector<FetchResult>;

    // Enrollment (fleet-scale-networking task 10): the role certificate its
    // bulk channel presents to frame stores. Without set_enrollment the
    // role answers both unsupported. `enrollment` must outlive the role;
    // its Apply should call set_bulk_tls.
    auto cert_request() -> std::expected<helm::oar::CertAnswer, helm::oar::Status> override;
    auto role_certificate(std::span<const std::byte> chain) -> helm::oar::Status override;
    auto set_enrollment(helm::RoleEnrollment& enrollment) noexcept -> void {
        _enrollment = &enrollment;
    }
    auto set_bulk_tls(const tls::Config& config) -> void;
    // The bulk channel's client configuration, once a certificate passed.
    [[nodiscard]] auto bulk_tls() const noexcept -> const std::optional<tls::Config>& {
        return _bulk.tls();
    }

    // One datagram from the underlay, from `outer_src` at `now`: through
    // the tunnel if there is one, then the Vtep and the VSwitch. True if a
    // data packet reached the VSwitch.
    auto receive(std::span<const std::byte> datagram, const Ipv6Address& outer_src,
                 VtepClock::time_point now) -> bool;
    // Reads up to `budget` datagrams from `endpoint` into the role, as
    // receive() does for each; returns how many were read.
    auto pump(DatagramEndpoint& endpoint, std::span<std::byte> buffer, std::size_t budget,
              VtepClock::time_point now) -> std::size_t;
    auto group_policy(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto group_usage(std::uint16_t cursor)
        -> std::expected<helm::oar::UsagePage, helm::oar::Status> override;
    auto group_members(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto security_policy(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto security_usage(std::uint16_t cursor)
        -> std::expected<helm::oar::SecurityUsagePage, helm::oar::Status> override;
    auto nat_usage(std::uint32_t cursor)
        -> std::expected<helm::oar::NatUsagePage, helm::oar::Status> override;
    auto stream_status(std::uint32_t cursor)
        -> std::expected<helm::oar::StreamStatusPage, helm::oar::Status> override;
    auto instance_metadata(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto instance_secrets(const helm::oar::InstanceSecrets& secrets) -> helm::oar::Status override;
    // A guest's login to one of its attachments (storage-vm-nvme task
    // 17), kept for its NIC and served through instance metadata; failed
    // without the metadata service.
    auto storage_login(const helm::oar::StorageLogin& login) -> helm::oar::Status override;
    // set_storage_access() from helm; unsupported without a storage target.
    auto storage_access(const helm::oar::StorageAccessRequest& request)
        -> helm::oar::Status override;
    auto group_membership(const helm::oar::MembershipRequest& request)
        -> std::expected<helm::oar::MembershipPage, helm::oar::Status> override;

    // Serves deferred transmit work on every function; true if any still
    // has work (call again soon).
    auto poll() -> bool;
    // Runs the Vtep's timers (keepalives, MTU probes, peer liveness), the
    // tunnel's (handshake retries, session expiry) and the VSwitch's
    // (router advertisements, multicast queries, flow expiry); returns
    // when it next needs to run, at most a second away.
    auto tick(VtepClock::time_point now) -> VtepClock::time_point;

    [[nodiscard]] auto function_count() const noexcept -> std::size_t { return _slots.size(); }
    // The NIC ID function `fn` serves, if it is attached.
    [[nodiscard]] auto attached(helm::oar::FunctionNumber fn) const -> std::optional<geneve::NicId>;
    // Null for a guest port.
    [[nodiscard]] auto function(helm::oar::FunctionNumber fn) -> VirtioNetFunction*;
    // Null for a virtio-net function.
    [[nodiscard]] auto guest_port(helm::oar::FunctionNumber fn) -> GuestPort*;
    [[nodiscard]] auto mappings() -> MappingTable& { return _mappings; }
    [[nodiscard]] auto vswitch() -> VSwitch& { return *_vswitch; }
    [[nodiscard]] auto vtep() -> Vtep& { return *_vtep; }
    // Null without a tunnel.
    [[nodiscard]] auto tunnel() -> Tunnel* { return _tunnel.get(); }
    [[nodiscard]] auto peer_set() -> TunnelPeerSet* { return _peer_set.get(); }
    // Null without a tunnel.
    [[nodiscard]] auto credentials() -> CredentialStore* { return _credentials.get(); }
    [[nodiscard]] auto counters() const noexcept -> const RoleCounters& { return _counters; }
    // The NICs' instance metadata records (one per function at most).
    [[nodiscard]] auto metadata() const noexcept -> const MetadataStore& { return *_metadata; }
    // The metadata service's parts; null without NetRoleConfig::metadata.
    [[nodiscard]] auto metadata_server() noexcept -> MetadataServer* { return _md_server.get(); }
    [[nodiscard]] auto metadata_tap() noexcept -> MetadataTap* { return _md_tap.get(); }
    [[nodiscard]] auto metadata_aliases() noexcept -> AliasTable* { return _aliases.get(); }
    // The storage target's TUN endpoint; null without storage_tun_fd.
    [[nodiscard]] auto storage_tap() noexcept -> MetadataTap* { return _st_tap.get(); }
    // The storage VM endpoint; null without NetRoleConfig::storage_vm.
    [[nodiscard]] auto storage_vm_target() noexcept -> StorageVmTarget* { return _st_vm.get(); }
    // Lets function `fn`'s NIC reach the storage target on its
    // attachments' ports (none closes it). False if `fn` has no NIC; a
    // clean or a new prepare of `fn` closes it.
    auto set_storage_access(helm::oar::FunctionNumber fn, StorageAccess access) -> bool;
    // What the metadata service answers a NIC from (Requirement 13.4).
    [[nodiscard]] auto metadata_view(std::uint64_t nic_id) const -> MetadataView;
    // Appends the metadata service's descriptors, so the caller's poll
    // wakes for them; poll() then serves them.
    auto metadata_poll_fds(std::vector<pollfd>& out) const -> void;

private:
    // A virtio-net function the role serves, or a guest port.
    struct Slot {
        std::unique_ptr<VirtioNetFunction> function;
        GuestPort* port{nullptr};
        std::optional<geneve::NicId> nic;
        helm::VmId vm{0};  // the VM nic was prepared for (held_functions)
    };

    NetRole(NetRoleConfig config, MapVerifier verifier);

    [[nodiscard]] auto slot(helm::oar::FunctionNumber fn) -> Slot*;
    // Disconnects the slot's NIC and puts its placeholder back.
    auto release(helm::oar::FunctionNumber fn, Slot& s) -> bool;
    auto start_metadata() -> std::expected<void, std::string>;
    auto start_storage() -> void;
    auto start_storage_vm() -> void;
    // Whether a pending vpc_stream notice's VNI has reached its sequence.
    [[nodiscard]] auto notice_superseded(const proto::FrameNotice& n) const -> bool;
    // The lookup worker, on the bulk channel's stores, once that started.
    auto start_lookups() -> void;
    // Notes which up peers still lack mtu_ok, and since when.
    auto track_mtu(VtepClock::time_point now) -> void;
    // Hands the VSwitch the edge peers and the healthy ones (those the
    // Vtep does not report down), when they changed
    // (vpc-internet-gateways Requirement 1.3).
    // Edges get keepalives like mapped peers (Vtep extra peers), so a
    // lost one leaves the edge set within the liveness timeout.
    [[nodiscard]] auto current_edges() const -> std::vector<Ipv6Address>;
    auto refresh_edges() -> void;
    // Hands the VSwitch the VNI's guest addresses from its last map_update,
    // filtered to each NIC's subnet once the VNI has a config, so the
    // mapping and the config give the same table in either order. False if
    // the VSwitch refused them (it then holds none for the VNI).
    auto refresh_neighbors(std::uint32_t vni) -> bool;
    // StreamApplier's hooks: the role's checks on a change, and publishing
    // it to the MappingTable and VSwitch.
    auto check_stream(const StreamChange& change) -> std::expected<void, StreamRefusal>;
    auto publish_stream(const StreamChange& change) -> void;
    auto wipe_stream(std::uint32_t vni) -> void;
    // Lookups: a VSwitch miss to hold; the worker's answers; a changed
    // view to publish; held packets to put back through the VSwitch.
    auto hold_lookup(const LookupMiss& miss, HeldPacket packet) -> bool;
    auto take_lookups() -> void;
    auto publish_lookup(const LookupPublish& p) -> void;
    auto reinject(std::vector<HeldPacket> packets) -> void;
    [[nodiscard]] auto wall_ms() const -> std::uint64_t;
    auto clear_stream(std::uint32_t vni) -> void;
    // Whether a per-VPC frame of `version`, its kind last applied at
    // `applied` (0 for never), goes on: always for a frame VNI; for a
    // stream VNI only when newer, which moves the VNI back to frames.
    auto frame_mode(std::uint32_t vni, std::uint64_t version, std::uint64_t applied) -> bool;
    // The attached NICs `state` makes local to this VTEP, ascending.
    [[nodiscard]] auto stream_locals(const VniState& state) const -> std::vector<std::uint64_t>;
    // The VSwitch's meters as group_usage entries (UsagePager's snapshot).
    auto usage_snapshot() -> helm::oar::UsagePager::Snapshot;
    // The VSwitch's security meters (SecurityUsagePager's snapshot).
    auto security_snapshot() -> helm::oar::SecurityUsagePager::Snapshot;

    NetRoleConfig _config;
    MapVerifier _verifier;
    MappingTable _mappings;
    std::unique_ptr<Tunnel> _tunnel;
    std::unique_ptr<TunnelPeerSet> _peer_set;
    std::unique_ptr<CredentialStore> _credentials;
    helm::RoleEnrollment* _enrollment{nullptr};
    std::unique_ptr<LookupWorker> _lookup_worker;
    std::optional<proto::EdgeGroup> _edge_group;  // the server's, once one arrived
    TlsFrameSource* _lookup_source{nullptr};  // owned by _lookup_worker, when start_bulk made it
    bool _reinjecting{false};                 // held packets going back: a miss now drops
    std::unique_ptr<Vtep> _vtep;
    std::unique_ptr<VSwitch> _vswitch;
    std::map<std::uint32_t, std::uint64_t> _vpc_versions;      // applied config version, by VNI
    std::map<std::uint32_t, NeighborUpdate> _guest_addresses;  // last map_update's, by VNI
    // Where each VNI moved back to frames left its stream.
    struct LeftStream {
        std::uint32_t incarnation{0};
        std::uint64_t sequence{0};
    };
    std::map<std::uint32_t, LeftStream> _left_streams;
    std::vector<Slot> _slots;
    NetRoleConfig::Clock::time_point _started;
    // Up peers without mtu_ok, with when tick() first saw them so, and the
    // last tick's time.
    std::map<Ipv6Address, VtepClock::time_point> _mtu_unproven;
    VtepClock::time_point _last_tick{};
    std::map<std::uint32_t, std::uint64_t> _group_versions;  // applied policy version, by VNI
    std::map<std::uint64_t, std::uint32_t> _nic_vnis;        // helm's VNI, by NIC ID
    helm::oar::UsagePager _usage;
    std::map<std::uint32_t, std::uint64_t> _members_versions;   // applied members version, by VNI
    std::map<std::uint32_t, std::uint64_t> _security_versions;  // applied policy version, by VNI
    // helm's VNI by NIC ID, kept for the security snapshot as _nic_vnis is
    // for the group one: each forgets a detached NIC once its final reading
    // has been taken.
    std::map<std::uint64_t, std::uint32_t> _security_nic_vnis;
    helm::oar::SecurityUsagePager _security_usage;
    helm::oar::NatUsagePager _nat_usage;
    helm::oar::StreamStatusPager _stream_status;
    helm::oar::MembershipPager _membership;
    std::unique_ptr<MetadataStore> _metadata;
    std::unique_ptr<AliasTable> _aliases;
    std::unique_ptr<MetadataServer> _md_server;
    std::unique_ptr<MetadataTap> _md_tap;
    std::unique_ptr<AliasTable> _st_aliases;
    std::unique_ptr<MetadataTap> _st_tap;
    std::unique_ptr<StorageVmTarget> _st_vm;
    StreamApplier _streams;
    LookupCache _lookups;  // after _config, which sizes it
    RoleCounters _counters;
    BulkChannel _bulk;  // after _counters, which it counts in
};

}  // namespace ak::oar::net
