// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// harbor's test controller (.kiro/specs/controller-interface/ task 5): a
// stand-in for kythira's EC2 module that signs commands and mapping
// updates and drives one server's helm over the ControllerLink, so harbor
// phases 3-5 run before kythira's module exists.
//
// Three pieces, each usable alone:
//
//   Signer          pure Ed25519 (RFC 8032) over the exact bytes hull and
//                   oar-net verify: slot bytes [0x00, 0xC0), and a
//                   MapUpdate's or TunnelPeers frame's every byte before
//                   its signature.
//   parse_line      the script language below, one action per line.
//   TestController  the mTLS server side of the ControllerLink: accepts
//                   helm, acknowledges its reports, sends signed
//                   envelopes with per-server sequence numbers that
//                   resume after the inventory's last_command_seq
//                   (Requirement 2.3), and waits for outcomes.
//
// Script language (blank lines and text after '#' are ignored; numbers
// are decimal or 0x-prefixed hex):
//
//   create-vm VM VCPUS MEMORY_MIB [drive SLOT FN ...]
//                        each drive a direct drive (nvme_drive) the VM gets
//                        at creation (storage-vm-nvme Requirement 20.2)
//   destroy-vm VM [persist]
//   list-vms
//   vm-status VM
//   attach-device VM SLOT nic FN VNI NIC_ID MAC   e.g. 1 2 nic 0 0x10 0x10 02:00:00:00:00:10
//   attach-device VM SLOT gpu|gpu-vf FN
//   detach-device VM SLOT nic|gpu|gpu-vf FN TIMEOUT_S force|destroy-vm
//   create-volume VOLUME OWNER_VM SIZE_GIB [STORE IMAGE_NAME]
//                        with STORE and the image's 64-hex-digit name: an
//                        image volume (oar-blk Requirement 8)
//   delete-volume VOLUME
//   attach-volume VOLUME VM SLOT FN
//   detach-volume VOLUME VM SLOT FN TIMEOUT_S force|destroy-vm|wait
//                        wait: cooperative detach; `busy` if the guest
//                        holds the disk past TIMEOUT_S
//   withdraw-detach VOLUME VM SLOT FN
//                        clears a busy cooperative detach's request
//   rewrap-volume VOLUME FROM_VM TO_VM
//   convert-volume LOCAL OWNER_VM NETWORK to-network|to-local MIB_PER_S
//                        copies a detached local volume into a network
//                        volume or back (0 MiB/s: unpaced; block-volume
//                        task 23.2)
//   create-network VNI
//   delete-network VNI
//   map-update VNI VERSION [NIC,MAC,VTEP[,GUEST_IP ...][,nocheck][,sg][,subnet=ID] ...]
//                        e.g. 0x10,02:00:00:00:00:10,fd00::1,10.0.0.5,fd12::5,subnet=7
//                        (guest IPs are what the ARP/ND proxy answers for;
//                        nocheck turns the NIC's source/destination check off,
//                        sg marks its security groups enforced, subnet=ID
//                        names its subnet; 0, none, when left out)
//   group-policy VNI VERSION drop
//   group-policy VNI VERSION multicast RATE_FRAMES BURST_FRAMES RATE_BYTES BURST_BYTES
//                MAX_REMOTE_VTEPS [MAX_GROUPS_PER_NIC]
//                        the VPC's broadcast/multicast policy (oar-net Requirement 10)
//   group-policy VNI VERSION subnets [ID,RATE_FRAMES,BURST_FRAMES,RATE_BYTES,BURST_BYTES,
//                MAX_REMOTE_VTEPS[,MAX_GROUPS_PER_NIC] ...]
//                        a multicast policy per opted-in subnet, every other
//                        subnet in drop (GroupPolicy version 2, vpc-subnets-routing
//                        task 12), e.g. group-policy 100 4 subnets 7,100,200,65536,131072,4
//   vpc-config VNI VERSION gateway=MAC block=PREFIX/LEN [block=...] [block6=PREFIX/56]
//              subnet=ID,PREFIX/LEN[,PREFIX/64],TABLE ... table=N[,main] ...
//              [gateway=ID,igw|eigw ...] [gateway=ID,nat,SUBNET,ADDR...[,blocks=I:B,...] ...]
//              [route=TABLE,PREFIX/LEN,local|NIC|igw:ID|eigw:ID|nat:ID ...]
//              [dns=ADDRESS ...] [domain=NAME] [lease=SECONDS]
//                        the VPC's blocks, subnets, route tables, gateways,
//                        DHCP options and gateway MAC (VpcConfig version 3,
//                        vpc-subnets-routing Requirements 1 to 5,
//                        vpc-internet-gateways Requirement 3), e.g. vpc-config 100 1
//                        gateway=02:00:00:00:ff:01 block=10.0.0.0/16
//                        block6=2001:db8:1200::/56
//                        subnet=7,10.0.1.0/24,2001:db8:1200:1::/64,1 table=1,main
//                        route=1,10.0.2.0/24,0x21 dns=10.0.0.2 domain=ec2.internal;
//                        every table gets its blocks' local routes without
//                        naming them, and lease defaults to 3600
//   group-members VNI VERSION [GROUP=VTEP[,VTEP ...] ...]
//                        a multicast VPC's per-group VTEP lists (oar-net
//                        Requirement 10.5), e.g. group-members 100 2
//                        239.1.2.3=fd00::1,fd00::2 ff05::42=fd00::2
//   instance-metadata NIC VNI VERSION INSTANCE_ID [KEY=VALUE ...]
//                        a NIC's signed instance metadata record (oar-net
//                        Requirement 13.4); keys image, type, account,
//                        hostname, az, region, eni, vpc, endpoint
//                        (enabled|disabled), tokens (optional|required), hop,
//                        device, launch, pending, user-data, each with a
//                        sample default, and assoc=PRIVATE,PUBLIC (repeatable,
//                        a public IPv4 association, vpc-internet-gateways
//                        Requirement 12.2), e.g. instance-metadata 17 100 1
//                        i-0123456789abcdef0 tokens=required hop=2
//   security-policy VNI VERSION [group=ID] [in=GROUP,PROTO,PORTS|TYPE/CODE,PEER]
//                   [out=...] [member=NIC,GROUP[,GROUP ...]]
//                   [track=NIC,TCP,UDPSTREAM,UDP,MAX] ...
//                        a VPC's security groups for this server
//                        (vpc-security-groups Requirement 5); PROTO tcp, udp,
//                        icmp, icmpv6, all or a number; PORTS N, N-M or any;
//                        ICMP TYPE/CODE with any for either; PEER a prefix or
//                        sg:ID, e.g. security-policy 100 1
//                        in=0x5601,tcp,8080,sg:0x5600 in=0x5600,tcp,80,0.0.0.0/0
//                        out=0x5600,all,any,0.0.0.0/0 member=17,0x5600,0x5601
//                        track=17,3600,120,45,1000
//   tunnel-peers VTEP VERSION [PEER_VTEP,KEY[,edge] ...]
//                        the WireGuard peers of this server's VTEP; KEY is the
//                        peer's X25519 public key as 64 hex digits, and edge
//                        flags an edge role's VTEP (TunnelPeers version 2)
//   edge-mapping snapshot SNAPSHOT_ID PART/COUNT SEQUENCE [ENTRY ...]
//   edge-mapping delta FROM TO ENTRY [ENTRY ...]
//                        a part of the regional edge table for this edge
//                        server (vpc-internet-gateways Requirement 7); ENTRY
//                        pool=PREFIX/LEN, igw=VNI,ID, eigw=VNI,ID,
//                        addr=PUBLIC,VNI,PRIVATE,ID[,OWNER_VTEP] or
//                        block=PUBLIC:PORT,VNI,ID,OWNER_VTEP, and with a
//                        leading '-' and the key alone to remove, e.g.
//                        edge-mapping delta 8 8 addr=203.0.113.9,100,10.0.1.5,0x21,fd00::1
//   issue-credential [LIFETIME_S [CELL]]
//                        waits for helm's next credential_request and
//                        answers it with a signed VtepCredential for that
//                        slot, VTEP, key and epoch, valid from now for
//                        LIFETIME_S (default 86400) in CELL (default 0);
//                        serials count up from 1 (fleet-scale-networking
//                        task 2)
//   issue-role-certificate CA_PEM CA_KEY_PEM [LIFETIME_S]
//                        waits for helm's next cert_request (a khold or
//                        hold role asking through helm for its storage
//                        identity, tls/role_identity.hpp) and answers it
//                        with a role_certificate for that slot: the CSR's
//                        key, subject and extensions (its server URI and
//                        IP SANs) in a leaf the CA_PEM/CA_KEY_PEM storage
//                        CA signs, valid from now for LIFETIME_S (default
//                        86400), chained leaf then CA (hull-host-agent
//                        task 12f)
//   credential-revocations CELL VERSION [SERIAL,NOT_AFTER ...]
//                        a cell's signed revocation list; NOT_AFTER is the
//                        revoked credential's, in Unix seconds
//   frame-notice KIND SCOPE SEQUENCE FILE
//                        announces FILE's bytes as a frame (link record 33;
//                        KIND vpc_stream, edge_mapping or security_policy,
//                        SCOPE its VNI or scope), its size and SHA-256 taken
//                        from the file when the line runs; with a frame
//                        store attached the frame is put there first
//                        (fleet-scale-networking task 12)
//   boot-image ASSIGNMENT_VERSION IMAGE_VERSION FILE [PROFILE]
//                        assigns FILE, a hull UKI, as this server's boot
//                        image (link record 25): its descriptor (kind hull,
//                        the file's size and SHA-256) is signed with the
//                        signing key as the image key, and the assignment
//                        with it as the controller key. The image itself
//                        is for the boot layer to serve, under
//                        v1/images/<sha256>/data (cold-start Requirement 2).
//                        With PROFILE, a signed AKMP model profile, the
//                        assignment names its SHA-256 (boot_image v2), which
//                        the boot layer serves under v1/profiles/<sha256>
//                        (host-model-profiles Requirement 5)
//   card-image ASSIGNMENT_VERSION IMAGE_VERSION FILE
//                        the same with kind card: FILE is a card image (an
//                        AKCI container, ak-card-pack) for the card's
//                        inactive eMMC slot (bluefield2-control-card
//                        Requirement 4.4)
//   power-policy VERSION TIER [FILE]
//                        a signed power-on policy (link record 20) at TIER
//                        with its default delays; with FILE, its SHA-256 as
//                        keep_image, which promotes the hull or card image
//                        helm booted (Requirement 4.7)
//   host-power on|off|cycle|hold [force]
//                        a signed host_power record (link record 21) with
//                        the next command sequence number, so `expect`
//                        reads its outcome: helm refuses all but `on` with
//                        conflict while VMs run, unless forced (drain
//                        first; bluefield2-control-card Requirement 8.4)
//   card-placement VERSION combined CONTROL | split CONTROL DATA
//                        a signed card_placement (link record 26): the
//                        cards by serial; helm keeps it and applies it at
//                        the card's next boot (bluefield2-control-card
//                        Requirement 8.2, task 12). No outcome comes back
//   service-vm-layout GENERATION FILE
//                        a signed service_vm_layout (link record 36): FILE's
//                        `service-vm` lines, read when the line runs, at
//                        GENERATION for this server; helm keeps the newest
//                        and writes it into the next host boot's frame
//                        (hull-host-agent Requirement 12.5, task 13e). No
//                        outcome comes back
//   decommission SEQ     the signed decommission (server-provisioning
//                        Requirement 5): helm sanitizes, reports and forgets
//                        its identity
//   helm-group VERSION GUESTS
//                        a signed helm_group (link record 27) for a kvm
//                        host: the group's size, 1 to 3, with the
//                        active guest's image. No outcome comes back;
//                        wait-helm-group reads the result
//   wait-helm-group GUESTS
//                        wait for a helm_group_status report listing
//                        GUESTS guests, exactly one active and the rest
//                        standby (helm-kvm-guests task 12)
//   wait-reconnect       keeps the link served until helm drops it (its card
//                        powered off or rebooted), then waits for helm to
//                        connect and register again, within the timeout
//   expect STATUS        the last command's outcome must be STATUS
//                        (ok, accepted, bad_signature, stale_sequence, wrong_server,
//                        busy, ...); its round trip, from the command's send
//                        to its outcome, is kept for last_outcome() (put the
//                        expect right after its command, or the time includes
//                        the lines between)
//   sleep MS             keeps the link served for MS milliseconds
//   wait-file PATH       keeps the link served until PATH exists (a harbor
//                        scenario's go-ahead), within the timeout; with a
//                        listener, takes helm back if it drops the link
//                        meanwhile (a renewed certificate reconnects it)
//   wait KIND            wait for a report of KIND (inventory, command_outcome,
//                        pool_state, vm_exited, map_applied, host_fault,
//                        group_usage, replica_status, volume_fault,
//                        attachment_status, demotion_confirmed, op_outcome,
//                        snapshot_progress)
//
// The RFC 8032 test keys are for harbor only; a real host image never
// compiles them in.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "helm/mailbox.hpp"
#include "proto/card_placement.hpp"
#include "proto/helm_group.hpp"
#include "proto/service_vm_layout.hpp"
#include "proto/boot_image.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/power_policy.hpp"
#include "proto/envelope.hpp"
#include "proto/link.hpp"
#include "proto/group_policy.hpp"
#include "proto/map_update.hpp"
#include "proto/report.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/security_policy.hpp"
#include "proto/tunnel_peers.hpp"
#include "proto/group_members.hpp"
#include "proto/instance_metadata.hpp"
#include "proto/vpc_config.hpp"
#include "proto/vtep_credential.hpp"
#include "harbor/frame_store.hpp"
#include "proto/frame_notice.hpp"
#include "tls/tls.hpp"

namespace ak::harbor {

inline constexpr std::size_t ed25519_secret_size = 32;

class Signer {
public:
    // A PEM private key (`openssl genpkey -algorithm ed25519`).
    [[nodiscard]] static auto from_pem(const std::string& pem) -> std::optional<Signer>;
    // A raw 32-byte Ed25519 secret, as RFC 8032 lists its test keys.
    [[nodiscard]] static auto from_raw(std::span<const std::byte, ed25519_secret_size> secret)
        -> std::optional<Signer>;

    Signer(Signer&&) noexcept;
    auto operator=(Signer&&) noexcept -> Signer&;
    Signer(const Signer&) = delete;
    auto operator=(const Signer&) -> Signer& = delete;
    ~Signer();

    [[nodiscard]] auto sign(std::span<const std::byte> message) const
        -> std::optional<proto::Ed25519Signature>;

    // A signed command slot for `body`, wrapped in an envelope.
    [[nodiscard]] auto envelope(std::uint64_t server_id, proto::KeyId key_id, std::uint64_t seq,
                                const helm::mailbox::Body& body) const
        -> std::optional<proto::EnvelopeBytes>;

    // `update` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto group_policy(const proto::GroupPolicy& policy) const
        -> std::optional<std::vector<std::byte>>;
    [[nodiscard]] auto map_update(const proto::MapUpdate& update) const
        -> std::optional<std::vector<std::byte>>;
    // `config` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto vpc_config(const proto::VpcConfigFrame& config) const
        -> std::optional<std::vector<std::byte>>;
    // `members` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto group_members(const proto::GroupMembers& members) const
        -> std::optional<std::vector<std::byte>>;
    // `metadata` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto instance_metadata(const proto::InstanceMetadata& metadata) const
        -> std::optional<std::vector<std::byte>>;
    // `policy` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto security_policy(const proto::SecurityPolicy& policy) const
        -> std::optional<std::vector<std::byte>>;
    // `mapping` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto edge_mapping(const proto::EdgeMapping& mapping) const
        -> std::optional<std::vector<std::byte>>;
    // `peers` encoded and signed (its signature field is ignored).
    [[nodiscard]] auto tunnel_peers(const proto::TunnelPeers& peers) const
        -> std::optional<std::vector<std::byte>>;
    // `credential` / `list` encoded and signed (the signature field is ignored).
    [[nodiscard]] auto vtep_credential(const proto::VtepCredential& credential) const
        -> std::optional<std::vector<std::byte>>;
    [[nodiscard]] auto credential_revocations(const proto::CredentialRevocations& list) const
        -> std::optional<std::vector<std::byte>>;
    // `assignment` encoded with its descriptor signed first, then the
    // whole record: harbor's one key stands for both the image key and
    // the controller key (both signature fields are ignored).
    [[nodiscard]] auto boot_image(const proto::BootImage& assignment) const
        -> std::optional<std::vector<std::byte>>;

private:
    struct Impl;
    explicit Signer(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> _impl;
};

// ---- Script ---------------------------------------------------------------

struct SendCommand {
    helm::mailbox::Body body;
};
struct SendMapUpdate {
    std::uint32_t vni{0};
    std::uint64_t map_version{0};
    std::vector<proto::MapEntry> entries;
    std::vector<proto::GuestIpv4> ipv4;
    std::vector<proto::GuestIpv6> ipv6;
};
struct SendGroupPolicy {
    std::uint32_t vni{0};
    std::uint64_t policy_version{0};
    proto::GroupMode mode{proto::GroupMode::drop};
    std::uint32_t rate_frames{0};
    std::uint32_t burst_frames{0};
    std::uint64_t rate_bytes{0};
    std::uint64_t burst_bytes{0};
    std::uint32_t max_remote_vteps{0};
    std::uint16_t max_groups_per_nic{0};
    // `subnets` form: GroupPolicy version 2, entries by ascending subnet.
    bool per_subnet{false};
    std::vector<proto::GroupSubnetLimits> subnets{};
};
struct SendTunnelPeers {
    proto::VtepAddress vtep{};
    std::uint64_t peers_version{0};
    std::vector<proto::TunnelPeer> peers;
};
// Every field of the frame but the server and key, which the controller
// fills in.
struct SendVpcConfig {
    proto::VpcConfigFrame config;
};
// Every field of the frame but the server and key.
struct SendGroupMembers {
    proto::GroupMembers members;
};
// Every field of the frame but the server and key.
struct SendInstanceMetadata {
    proto::InstanceMetadata metadata;
};
// Every field of the frame but the server and key.
struct SendSecurityPolicy {
    proto::SecurityPolicy policy;
};
// Every field of the frame but the server and key.
struct SendEdgeMapping {
    proto::EdgeMapping mapping;
};
struct IssueCredential {
    std::uint64_t lifetime_s{86400};
    std::uint32_t cell_id{0};
};
struct IssueRoleCertificate {
    std::string ca_path;   // the storage CA's certificate (PEM), read when the action runs
    std::string key_path;  // its private key (PEM)
    std::uint64_t lifetime_s{86400};
};
struct SendRevocations {
    std::uint32_t cell_id{0};
    std::uint64_t list_version{0};
    std::vector<proto::Revocation> entries;
};
struct SendFrameNotice {
    proto::FrameKind kind{proto::FrameKind::vpc_stream};
    std::uint32_t scope{0};
    std::uint64_t sequence{0};
    std::string path;  // the frame, read when the action runs
};
// A hull image assigned to the server (link record 25): the file's
// SHA-256 and size, signed as a release, inside a signed assignment.
struct SendBootImage {
    std::uint64_t assignment_version{0};
    std::uint64_t image_version{0};
    std::string path;  // the image, read when the action runs
    proto::HostImageKind kind{proto::HostImageKind::hull};
    std::string profile;  // the model profile, if any, hashed when the action runs
};
struct SendPowerPolicy {
    std::uint64_t policy_version{0};
    std::uint8_t tier{0};
    std::string keep;  // the image to promote, hashed when the action runs; empty: none
};
struct SendDecommission {
    std::uint64_t seq{0};
};
struct SendCardPlacement {
    std::uint64_t placement_version{0};
    proto::CardPlacementKind placement{proto::CardPlacementKind::combined};
    std::string control_serial;
    std::string data_serial;  // empty unless split
};
struct SendServiceVmLayout {
    std::uint64_t generation{0};
    std::string path;  // the lines, read when the action runs
};
struct SendHelmGroup {
    std::uint64_t group_version{0};
    std::uint8_t guests{1};
};
struct WaitHelmGroup {
    std::uint8_t guests{1};
};
struct SendHostPower {
    proto::HostPowerAction action{proto::HostPowerAction::on};
    bool force{false};
};
struct WaitReconnect {};
struct ExpectOutcome {
    proto::CommandStatus status{proto::CommandStatus::ok};
};
struct WaitReport {
    proto::ReportKind kind{proto::ReportKind::inventory};
};
struct SleepFor {
    std::chrono::milliseconds duration{0};
};
struct WaitFile {
    std::string path;
};

// The outcome the last `expect` matched.
struct LastOutcome {
    std::uint64_t seq{0};
    proto::CommandStatus status{proto::CommandStatus::ok};
    std::chrono::microseconds round_trip{0};
};

using Action =
    std::variant<SendCommand, SendMapUpdate, SendGroupPolicy, SendTunnelPeers, SendVpcConfig,
                 SendGroupMembers, SendInstanceMetadata, SendSecurityPolicy, SendEdgeMapping,
                 IssueCredential, IssueRoleCertificate, SendRevocations, SendFrameNotice,
                 SendBootImage, SendPowerPolicy, SendDecommission, SendHostPower, SendCardPlacement,
                 SendServiceVmLayout, ExpectOutcome, WaitReport, SleepFor, WaitFile, WaitReconnect,
                 SendHelmGroup, WaitHelmGroup>;

// One script line: an action, nothing (blank or comment), or a message
// saying what is wrong with it.
[[nodiscard]] auto parse_line(std::string_view line)
    -> std::expected<std::optional<Action>, std::string>;

[[nodiscard]] auto to_string(const proto::Report& report) -> std::string;

// issue-role-certificate's signing: a leaf for the DER PKCS#10 `csr`
// (its key, subject and requested extensions) from the storage CA in the
// PEM files `ca_path` and `key_path`, then the CA, both DER, leaf first,
// as role_certificate carries them.
[[nodiscard]] auto sign_role_csr(std::span<const std::byte> csr, const std::string& ca_path,
                                 const std::string& key_path, std::uint64_t lifetime_s,
                                 std::uint64_t serial)
    -> std::expected<std::vector<std::byte>, std::string>;

// ---- Controller -----------------------------------------------------------

struct ControllerOptions {
    tls::Config tls;  // role server; ca_pem is the CA that issues server certs
    std::uint64_t server_id{0};
    proto::KeyId key_id{0};
    std::chrono::milliseconds timeout{std::chrono::seconds{30}};
    // Called with every report as it arrives (e.g. to print it).
    std::function<void(const proto::Report&)> on_report;
    // Called when wait-file took helm back after it dropped the link (a
    // renewed certificate reconnects it), with the file being waited for.
    std::function<void(const std::string&)> on_reconnect;
};

class TestController {
public:
    [[nodiscard]] static auto create(ControllerOptions options, Signer signer)
        -> std::expected<TestController, std::string>;

    // Waits for helm to connect and register (hello, then its inventory).
    [[nodiscard]] auto accept(tls::Listener& listener) -> std::expected<void, std::string>;

    // Runs one action. Errors name what failed.
    [[nodiscard]] auto run(const Action& action) -> std::expected<void, std::string>;

    // Where frame-notice puts each frame before announcing it (task 12);
    // null (the default) announces only. `store` must outlive this.
    auto set_frame_store(FrameStore* store) noexcept -> void { _frame_store = store; }
    // Where wait-reconnect accepts helm again; null (the default) makes it
    // fail. `listener` must outlive this.
    auto set_listener(tls::Listener* listener) noexcept -> void { _listener = listener; }

    // The sequence number the next command gets.
    [[nodiscard]] auto next_seq() const noexcept -> std::uint64_t { return _next_seq; }
    [[nodiscard]] auto boot_id() const noexcept -> std::uint64_t { return _boot_id; }
    [[nodiscard]] auto last_outcome() const noexcept -> const std::optional<LastOutcome>& {
        return _last_outcome;
    }
    [[nodiscard]] auto inventory() const noexcept -> const std::optional<proto::Inventory>& {
        return _inventory;
    }

private:
    TestController(ControllerOptions options, Signer signer, tls::Context ctx);

    auto send(proto::RecordType type, std::span<const std::byte> payload)
        -> std::expected<void, std::string>;
    // Reads and handles records until `done` holds or the timeout passes.
    auto pump(const std::function<bool(const proto::Report&)>& done)
        -> std::expected<proto::Report, std::string>;
    // The same until `deadline`: nullopt once it passes.
    auto pump_until(const std::function<bool(const proto::Report&)>& done,
                    tls::Clock::time_point deadline)
        -> std::expected<std::optional<proto::Report>, std::string>;
    auto handle(const proto::Record& rec)
        -> std::expected<std::optional<proto::Report>, std::string>;

    ControllerOptions _options;
    Signer _signer;
    tls::Context _ctx;
    std::optional<tls::Stream> _stream;
    proto::RecordDecoder _decoder;
    std::uint64_t _boot_id{0};
    std::uint64_t _last_report_seq{0};
    std::uint64_t _next_seq{1};
    std::uint64_t _last_command_seq{0};
    tls::Clock::time_point _last_command_sent;
    tls::Listener* _listener{nullptr};
    std::optional<LastOutcome> _last_outcome;
    std::optional<proto::Inventory> _inventory;
    std::vector<proto::Report> _backlog;  // reports read but not yet waited for
    std::uint64_t _next_serial{1};        // the next VtepCredential serial
    FrameStore* _frame_store{nullptr};
};

}  // namespace ak::harbor
