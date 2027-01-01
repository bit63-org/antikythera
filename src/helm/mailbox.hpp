// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Control-plane mailbox: the only channel between the control-plane role
// (helm) and the host agent (hull). It is a register file in the control
// device's BAR0; the agent maps it through VFIO and never gives the device
// any DMA mapping, so every message lives in device memory and is copied
// out once with MMIO before it is parsed.
//
// All multi-byte fields are little-endian (PCIe native order).
//
// BAR0 layout:
//   0x000  MAGIC        RO  'AKMB'
//   0x004  VERSION      RO  protocol version
//   0x008  CMD_DOORBELL RO  device->host: incremented when CMD_SLOT holds a new command
//   0x00C  RSP_DOORBELL WO  host->device: response written to RSP_SLOT
//   0x010  EVT_DOORBELL WO  host->device: event written to EVT_SLOT
//   0x100  CMD_SLOT     256 bytes, device writes, host reads
//   0x200  RSP_SLOT     256 bytes, host writes, device reads
//   0x300  EVT_SLOT     256 bytes, host writes, device reads
//
// Slot layout (256 bytes):
//   0x00  header (32 bytes):
//           0x00 magic u32 | 0x04 version u16 | 0x06 type u16 | 0x08 seq u64
//           0x10 body_len u16 | 0x12 key_id u16 | 0x14 reserved (4 bytes, zero)
//           0x18 server_id u64
//   0x20  body   (up to 160 bytes; body_len says how much is meaningful)
//   0xC0  Ed25519 signature (64 bytes) over bytes [0x00, 0xC0) -- controller
//         commands only; zero in helm's own commands (is_helm_command)

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

namespace ak::helm::mailbox {

inline constexpr std::uint32_t magic = 0x424D'4B41;  // "AKMB" read as little-endian bytes
// Version 2 assigned key_id (two of version 1's six reserved header bytes).
// Version 3 grew the header to 32 bytes for server_id, so a signed command
// names the one server it is for, and gave ATTACH_DEVICE the NIC's VPC,
// NIC ID and MAC. Nothing speaks older versions, so decode accepts 3 only.
inline constexpr std::uint16_t protocol_version = 3;

namespace reg {
inline constexpr std::size_t magic = 0x000;
inline constexpr std::size_t version = 0x004;
inline constexpr std::size_t cmd_doorbell = 0x008;
inline constexpr std::size_t rsp_doorbell = 0x00C;
inline constexpr std::size_t evt_doorbell = 0x010;
inline constexpr std::size_t cmd_slot = 0x100;
inline constexpr std::size_t rsp_slot = 0x200;
inline constexpr std::size_t evt_slot = 0x300;
inline constexpr std::size_t bar0_size = 0x1000;
}  // namespace reg

inline constexpr std::size_t slot_size = 256;
inline constexpr std::size_t header_size = 32;
inline constexpr std::size_t signature_size = 64;
inline constexpr std::size_t signature_offset = slot_size - signature_size;  // 0xC0
inline constexpr std::size_t max_body = signature_offset - header_size;      // 160
inline constexpr std::size_t header_key_id_offset = 0x12;
inline constexpr std::size_t header_reserved_offset = 0x14;
inline constexpr std::size_t header_reserved_size = 4;
inline constexpr std::size_t header_server_id_offset = 0x18;

// Which controller signing key signed a command
// (.kiro/specs/controller-interface/ Requirement 1.3). It sits inside the
// signed bytes [0x00, 0xC0), so hull picks the verification key from data
// the signature covers, never from the unsigned envelope around the slot.
// Commands carry a non-zero key ID; responses and events are not signed and
// carry no_key_id.
using KeyId = std::uint16_t;
inline constexpr KeyId no_key_id = 0;

// The server a command is for (.kiro/specs/controller-interface/ Requirement
// 1.2, design "Envelope"). Like key_id it lies inside the signed bytes, so a
// command signed for one server is refused by every other server's hull
// before any other check, whatever their sequence floors. Commands carry a
// non-zero server ID; responses and events carry no_server_id.
using ServerId = std::uint64_t;
inline constexpr ServerId no_server_id = 0;

using Slot = std::array<std::byte, slot_size>;

// Message types. Values are part of the wire protocol: never renumber.
enum class Type : std::uint16_t {
    // Commands (operator -> control plane -> host agent).
    create_vm = 0x0001,
    destroy_vm = 0x0002,
    list_vms = 0x0003,
    vm_status = 0x0004,
    attach_device = 0x0010,  // NIC VF, storage function, GPU / GPU VF
    detach_device = 0x0011,
    create_volume = 0x0020,
    delete_volume = 0x0021,
    attach_volume = 0x0022,
    detach_volume = 0x0023,
    rewrap_volume = 0x0024,
    withdraw_detach = 0x0025,  // helm's: withdraws a busy cooperative detach
    convert_volume = 0x0026,   // copies a local volume to network storage or back
    create_network = 0x0030,   // VPC
    delete_network = 0x0031,
    gpu_vf_config = 0x0040,  // reserved: GPU support is designed, not yet built
    // helm's own commands (cold-start Requirement 4.4): unsigned, see
    // is_helm_command.
    standing_chunk = 0x0050,  // part of the standing set
    standing_start = 0x0051,  // start one instance of that set
    cell_key_chunk = 0x0052,  // part of a cell key certificate or revocation list
    // helm's relays on `kvm` (.kiro/specs/helm-kvm-guests/): unsigned slots
    // whose body is a controller-signed link record, see is_helm_command.
    host_power = 0x0060,  // a proto::HostPower record: power the host off or cycle it
    helm_group = 0x0061,  // a proto::HelmGroup record: grow, shrink or hand over the group
    // A storage host's service VMs (.kiro/specs/hull-host-agent/
    // Requirement 11.6): a controller-signed command, relayed by helm.
    service_vm = 0x0062,      // read, stop, start or sanitize one service VM
    helm_disk_boot = 0x0063,  // read or set the host's helm disk boot entries
    // bluefield2-control-card task 12: the VMs hull runs, for a helm that
    // restarted in place (unsigned: it changes nothing).
    vm_census = 0x0064,
    // storage-vm-nvme task 17d: the logins of a VM's iSCSI boot volume, for
    // its firmware (unsigned: see IScsiBoot).
    iscsi_boot = 0x0065,
    // helm-kvm-guests task 5b: the active helm guest says it has handed
    // over (unsigned: it only lets hull stop the guest that sent it).
    helm_handover = 0x0066,

    // Responses (host agent -> control plane).
    response = 0x0100,

    // Events (host agent -> control plane).
    vm_exited = 0x0200,
    device_released = 0x0201,  // slot/function reset done; control plane wipes or scrubs next
    host_fault = 0x0202,
    scrub_done = 0x0203,         // reserved for GPU scrub
    boot_released = 0x0204,      // hull is done with the boot function
    drive_sanitized = 0x0205,    // one service VM drive's sanitize finished
    service_vm_state = 0x0206,   // a service VM's state, on each change and each connect
    provisioned = 0x0207,        // kvm: the frame hull measured this boot (epoch, SHA-256)
    direct_drive = 0x0208,       // one direct drive's state (storage-vm-nvme Requirement 20)
    helm_group_status = 0x0209,  // kvm: one piece of a helm_group_status report body
    handover_asked = 0x020A,     // kvm: hull wants a helm guest image, or the handover
};

[[nodiscard]] auto is_command(Type t) noexcept -> bool;

// helm's own commands: STANDING_CHUNK, STANDING_START and CELL_KEY_CHUNK
// (.kiro/specs/cold-start/ Requirement 4.4-4.5). They carry no controller
// signature of their own: key_id is no_key_id and the signature bytes are
// zero. They still name the server. What makes hull act on them is the
// controller signature over the whole standing set they carry, which hull
// verifies itself once the set is complete. They never consume or check
// a command sequence number. hull takes them only at the start of a boot,
// before the first signed command is accepted.
//
// CELL_KEY_CHUNK (kythira fleet-cells Requirement 5) works the same way
// for a CellKeyCertificate or CellKeyRevocations (proto/cell_key.hpp),
// signed by a compiled-in root key, and is taken at any time: a cell's
// controller may rotate its key while the host runs, and hull holds its
// certified keys in memory only, so helm sends every one again after
// HOST_FAULT agent_restarted.
//
// HOST_POWER and HELM_GROUP (helm-kvm-guests Requirements 9.2 and 11.1)
// carry one whole controller-signed link record each, which hull verifies
// under the record's own key ID and server ID; they are taken at any time.
// helm relays the frame the controller sent it, unmodified, so the
// controller's signature is what makes hull act and a compromised helm
// guest can neither power the host down nor change the helm group by
// itself. A host_power record's seq is in the server's envelope sequence
// space, so hull's sequence floor refuses a replayed one; a helm_group
// record is ordered by its group_version.
//
// HELM_DISK_BOOT (helm-kvm-guests task 5b) is helm's own request about the
// host's UEFI boot entries for the helm disk's two slots, which a guest
// cannot reach: read them, set BootNext to one slot's entry, or put one
// slot's entry before the other's in BootOrder. hull touches no other
// variable or entry. It needs no controller signature because it gives
// helm nothing it lacks: helm already writes both slots' images, and the
// host's firmware and hull check those images' signatures before running
// them. Taken at any time, on kvm only.
//
// HELM_HANDOVER (task 5b) is the active guest's word that it has handed
// over to a standby hull started on the named image: it lets hull stop
// only the guest that sent it, which a guest can always bring about by
// exiting, so it needs no signature either. On kvm only.
[[nodiscard]] auto is_helm_command(Type t) noexcept -> bool;

struct Header {
    std::uint32_t magic{mailbox::magic};
    std::uint16_t version{protocol_version};
    Type type{Type::response};
    std::uint64_t seq{0};
    std::uint16_t body_len{0};
    KeyId key_id{no_key_id};
    ServerId server_id{no_server_id};
};

// A message copied out of a slot. Owns its bytes, so it stays valid after
// the device overwrites the slot.
struct Message {
    Header header;
    std::array<std::byte, max_body> body{};
    std::array<std::byte, signature_size> signature{};

    [[nodiscard]] auto body_bytes() const noexcept -> std::span<const std::byte> {
        return std::span{body}.first(header.body_len);
    }
};

enum class DecodeError : std::uint8_t {
    bad_magic,
    bad_version,
    unknown_type,
    body_too_long,
    reserved_not_zero,  // reserved header bytes or bytes past body_len are non-zero
    bad_key_id,         // a command with no_key_id, or a response/event with a key ID
    bad_server_id,      // a command with no_server_id, or a response/event with one
};

[[nodiscard]] auto to_string(DecodeError e) noexcept -> const char*;

// Strict decode of one slot. Rejects anything not exactly well-formed;
// does not check signatures or sequence numbers (the agent does both).
[[nodiscard]] auto decode(const Slot& slot) noexcept -> std::expected<Message, DecodeError>;

// Encodes a message into a slot, zero-filling everything unused.
[[nodiscard]] auto encode(const Header& header, std::span<const std::byte> body,
                          std::span<const std::byte, signature_size> signature)
    -> std::expected<Slot, DecodeError>;

// ---- Command bodies -------------------------------------------------------

enum class BootMode : std::uint8_t {
    volume = 1,  // boot from an attached (endpoint-provided) volume via guest firmware
};

// A PCIe function on the backplane: which slot, which function in it, and
// what kind of function the command expects it to be. hull checks all three
// against its boot inventory (hull-host-agent Requirement 5.4).
//   slot u8 | device_type u8 | function u16  (4 bytes)
enum class DeviceType : std::uint8_t {
    nic_vf = 1,
    blk_fn = 2,
    gpu_whole = 3,  // reserved: GPU support is designed, not yet built
    gpu_vf = 4,     // reserved
    // A direct-attached drive (storage-vm-nvme Requirement 20): a whole
    // host NVMe drive passed straight to one VM, named only by CREATE_VM.
    nvme_drive = 5,
};

struct DeviceRef {
    std::uint8_t slot{0};
    DeviceType type{DeviceType::nic_vf};
    std::uint16_t function{0};

    friend auto operator==(const DeviceRef&, const DeviceRef&) -> bool = default;
};

// CREATE_VM: vm_id u64 | vcpus u16 | memory_mib u32 | boot_mode u8 |
// drive_count u8 | drives [drive_count] x device (4)
// (16 + 4 x drive_count bytes). The drives are direct-attached drives
// (.kiro/specs/storage-vm-nvme/ Requirement 20, DeviceType::nvme_drive),
// each named once, at most max_vm_direct_drives: a whole host NVMe drive
// that the VM holds from its creation to its destruction. CREATE_VM is
// the only command that hands one out; ATTACH_DEVICE and DETACH_DEVICE
// refuse the type. drive_count was a reserved zero byte, so the 16-byte
// body of a controller that predates it still means no drives.
inline constexpr std::size_t max_vm_direct_drives = 16;

struct CreateVm {
    std::uint64_t vm_id{0};
    std::uint16_t vcpus{0};
    std::uint32_t memory_mib{0};
    BootMode boot_mode{BootMode::volume};
    std::vector<DeviceRef> drives{};  // DeviceType::nvme_drive each
    friend auto operator==(const CreateVm&, const CreateVm&) -> bool = default;
};

inline constexpr std::uint8_t destroy_flag_persist_volumes = 0x01;
inline constexpr std::uint8_t destroy_flags_known = destroy_flag_persist_volumes;

struct DestroyVm {
    std::uint64_t vm_id{0};
    bool persist_volumes{false};
    friend auto operator==(const DestroyVm&, const DestroyVm&) -> bool = default;
};

enum class BodyError : std::uint8_t {
    wrong_type,
    wrong_length,
    invalid_field,
    reserved_type,  // the type is reserved in the protocol and has no body yet
};

[[nodiscard]] auto to_string(BodyError e) noexcept -> const char*;

[[nodiscard]] auto decode_create_vm(const Message& msg) noexcept
    -> std::expected<CreateVm, BodyError>;
[[nodiscard]] auto decode_destroy_vm(const Message& msg) noexcept
    -> std::expected<DestroyVm, BodyError>;

// Every other body. Layouts are listed field by field; all integers are
// little-endian and every reserved byte must be zero. Identifiers (VM,
// volume, NIC) are controller-assigned and never zero.

// What hull does when the guest has not ejected a function by the timeout
// (hull-host-agent Requirement 7.2).
//
// `wait` (DETACH_VOLUME only) is cooperative detach
// (.kiro/specs/block-volume-service/ Requirement 3.3, design "Detach
// blocked while mounted"): helm asks the guest to release the function
// and relays the command to hull only once it has, so hull's hot-unplug
// finds a device the guest has already let go of and never ejects one it
// still holds. A guest that does not release it by timeout_s leaves the
// volume attached and serving; helm answers the command `busy` itself.
// force and destroy_vm on a network volume need its attachment fenced
// first (Requirement 3.5).
enum class DetachPolicy : std::uint8_t {
    force = 1,       // hot-unplug anyway
    destroy_vm = 2,  // destroy the whole VM
    wait = 3,        // only after the guest released it; never forced
};

inline constexpr std::uint16_t max_detach_timeout_s = 600;
inline constexpr std::uint32_t max_volume_gib = 65536;  // 64 TiB
inline constexpr std::uint32_t max_vni = 0xFF'FFFF;     // VNIs are 24 bits

// LIST_VMS: empty body.
struct ListVms {
    friend auto operator==(const ListVms&, const ListVms&) -> bool = default;
};

// VM_STATUS: vm_id u64  (8 bytes)
struct VmStatus {
    std::uint64_t vm_id{0};
    friend auto operator==(const VmStatus&, const VmStatus&) -> bool = default;
};

// ATTACH_DEVICE: vm_id u64 | device (4) | vni u32 | nic_id u64 | mac [6] |
// rsvd [2]  (32 bytes)
// Storage functions are attached only with ATTACH_VOLUME, which is what
// makes helm deliver the volume key, so device.type must not be blk_fn.
// For a NIC VF the controller names the VPC (1 <= vni <= 0xFFFFFF), the
// region-unique NIC ID (non-zero) and the MAC (locally administered
// unicast); helm hands them to oar-net, the only place they are set
// (helm-control-plane Requirement 8.1). For a GPU they must all be zero.
using Mac = std::array<std::byte, 6>;

struct AttachDevice {
    std::uint64_t vm_id{0};
    DeviceRef device;
    std::uint32_t vni{0};
    std::uint64_t nic_id{0};
    Mac mac{};
    friend auto operator==(const AttachDevice&, const AttachDevice&) -> bool = default;
};

// DETACH_DEVICE: vm_id u64 | device (4) | timeout_s u16 | policy u8 | rsvd u8
// (16 bytes). device.type must not be blk_fn; 1 <= timeout_s <= 600;
// policy force or destroy_vm (NICs and GPUs have no cooperative release).
struct DetachDevice {
    std::uint64_t vm_id{0};
    DeviceRef device;
    std::uint16_t timeout_s{0};
    DetachPolicy policy{DetachPolicy::force};
    friend auto operator==(const DetachDevice&, const DetachDevice&) -> bool = default;
};

// CREATE_VOLUME: volume_id u64 | owner_vm u64 | size_gib u32  (20 bytes)
// 1 <= size_gib <= 65536.
// An image volume (oar-blk Requirement 8) adds its image source:
//   ... | image_store u16 | reserved u16 | image_name [32]  (56 bytes)
// image_store (non-zero) names an object store the storage role is
// configured with; image_name is the image's name, the SHA-256 of its
// manifest (never all zero). The volume is that image under a throwaway
// overlay: helm creates no volume key for it, and draws a fresh ephemeral
// key at each ATTACH_VOLUME instead.
inline constexpr std::size_t image_name_size = 32;
using ImageName = std::array<std::byte, image_name_size>;

struct CreateVolume {
    std::uint64_t volume_id{0};
    std::uint64_t owner_vm{0};
    std::uint32_t size_gib{0};
    std::uint16_t image_store{0};  // non-zero: an image volume
    ImageName image_name{};        // set exactly when image_store is
    friend auto operator==(const CreateVolume&, const CreateVolume&) -> bool = default;
};

// DELETE_VOLUME: volume_id u64  (8 bytes)
struct DeleteVolume {
    std::uint64_t volume_id{0};
    friend auto operator==(const DeleteVolume&, const DeleteVolume&) -> bool = default;
};

// ATTACH_VOLUME: volume_id u64 | vm_id u64 | device (4)  (20 bytes)
//   [| interface u8 | rsvd [3]]  (24 bytes)
// device.type must be blk_fn. interface (storage-vm-nvme Requirements 6.2
// and 14) is the proto::GuestBlockInterface the guest sees: 1 virtio_blk
// or 2 nvme, which a function emulates, or 3 nvme_tcp or 4 iscsi, which
// the guest's own initiator reaches over its NIC at a target function
// (device.function has oar::target_function_bit; helm checks the pairing,
// draws the login names and secrets, and opens the storage port to the
// VM's NICs). The 20-byte shape, from a sender that predates it, names
// none: 0, which is virtio_blk.
inline constexpr std::uint8_t volume_interface_none = 0;
inline constexpr std::uint8_t volume_interface_virtio_blk = 1;
inline constexpr std::uint8_t volume_interface_nvme = 2;
inline constexpr std::uint8_t volume_interface_nvme_tcp = 3;
inline constexpr std::uint8_t volume_interface_iscsi = 4;

struct AttachVolume {
    std::uint64_t volume_id{0};
    std::uint64_t vm_id{0};
    DeviceRef device;
    std::uint8_t interface{volume_interface_none};
    friend auto operator==(const AttachVolume&, const AttachVolume&) -> bool = default;
};

// DETACH_VOLUME: volume_id u64 | vm_id u64 | device (4) | timeout_s u16 |
// policy u8 | rsvd u8  (24 bytes). device.type must be blk_fn; any policy.
struct DetachVolume {
    std::uint64_t volume_id{0};
    std::uint64_t vm_id{0};
    DeviceRef device;
    std::uint16_t timeout_s{0};
    DetachPolicy policy{DetachPolicy::force};
    friend auto operator==(const DetachVolume&, const DetachVolume&) -> bool = default;
};

// WITHDRAW_DETACH: volume_id u64 | vm_id u64 | device (4)  (20 bytes)
// device.type must be blk_fn. Withdraws a cooperative detach the guest
// has not acted on (.kiro/specs/block-volume-service/ Requirement 3.3,
// design "Detach blocked while mounted"): helm clears the function's
// eject request and the attachment carries on as if no detach had been
// asked. helm answers it itself and never relays it, like the `busy`
// answer it replaces; hull answers one that reaches it `unsupported`.
struct WithdrawDetach {
    std::uint64_t volume_id{0};
    std::uint64_t vm_id{0};
    DeviceRef device;
    friend auto operator==(const WithdrawDetach&, const WithdrawDetach&) -> bool = default;
};

// REWRAP_VOLUME: volume_id u64 | from_vm u64 | to_vm u64  (24 bytes)
// Names the current owner as well as the new one, so a stale or reordered
// command cannot move a volume it no longer describes. from_vm != to_vm.
struct RewrapVolume {
    std::uint64_t volume_id{0};
    std::uint64_t from_vm{0};
    std::uint64_t to_vm{0};
    friend auto operator==(const RewrapVolume&, const RewrapVolume&) -> bool = default;
};

// CONVERT_VOLUME: local_volume_id u64 | owner_vm u64 | network_volume_id
// u64 | direction u8 | rsvd u8 | rsvd u16 | mib_per_s u32  (32 bytes)
// Local <-> network conversion (.kiro/specs/block-volume-service/
// Requirement 8.6, design "Local <-> network conversion"): copies one
// detached volume into another on the local volume's server, rewrapping
// every block from the source's key to the target's. Both volumes exist
// already: the local one is a disk volume (CREATE_VOLUME, not an image)
// owned by owner_vm, and the network one is the controller's, configured
// with a utility attachment for this server (read-write when it is the
// target) whose key helm holds. direction says which is the source.
// mib_per_s paces the copy (0: as fast as the media go). hull answers ok
// once it has checked the signature; helm then starts the copy on the
// storage role and reports its progress (conversion_progress) until it
// ends. The two volume IDs differ; direction is known; reserved bytes are
// zero.
enum class ConvertDirection : std::uint8_t {
    to_network = 1,  // the local volume is the source
    to_local = 2,    // the network volume is the source
};

struct ConvertVolume {
    std::uint64_t local_volume_id{0};
    std::uint64_t owner_vm{0};
    std::uint64_t network_volume_id{0};
    ConvertDirection direction{ConvertDirection::to_network};
    std::uint32_t mib_per_s{0};
    friend auto operator==(const ConvertVolume&, const ConvertVolume&) -> bool = default;
};

// CREATE_NETWORK / DELETE_NETWORK: vni u32  (4 bytes), 1 <= vni <= 0xFFFFFF.
struct CreateNetwork {
    std::uint32_t vni{0};
    friend auto operator==(const CreateNetwork&, const CreateNetwork&) -> bool = default;
};

struct DeleteNetwork {
    std::uint32_t vni{0};
    friend auto operator==(const DeleteNetwork&, const DeleteNetwork&) -> bool = default;
};

// GPU_VF_CONFIG has no body yet: decoding it fails with reserved_type.

// STANDING_CHUNK: total u32 | offset u32 | len u16 | rsvd u16 | bytes [len]
// (12 + len bytes). One piece of a standing set (proto/standing_set.hpp,
// up to max_standing_transfer bytes), in the chunk rules helm's OarLink
// transfers use: offset 0 starts a new transfer, every later chunk
// continues exactly where the last ended with the same total, and anything
// else aborts the transfer. 1 <= len <= max_standing_chunk,
// offset + len <= total, 1 <= total <= max_standing_transfer. The answer
// to the chunk that completes the set says whether hull accepted it
// (signature, server); earlier chunks are answered ok.
inline constexpr std::size_t standing_chunk_fixed_size = 12;
inline constexpr std::size_t max_standing_chunk = max_body - standing_chunk_fixed_size;  // 148
// proto::max_standing_set_size; hull/standing_starts.cpp pins them equal.
inline constexpr std::uint32_t max_standing_transfer = 384U * 1024U;

struct StandingChunk {
    std::uint32_t total{0};
    std::uint32_t offset{0};
    std::uint16_t len{0};
    std::array<std::byte, max_standing_chunk> bytes{};

    [[nodiscard]] auto chunk_bytes() const noexcept -> std::span<const std::byte> {
        return std::span{bytes}.first(std::min<std::size_t>(len, max_standing_chunk));
    }
    friend auto operator==(const StandingChunk&, const StandingChunk&) -> bool = default;
};

// CELL_KEY_CHUNK: the STANDING_CHUNK layout and chunk rules, carrying one
// cell key frame (told apart by magic) of 1..max_cell_key_transfer bytes.
// The answer to the chunk that completes the frame says whether hull
// installed it; earlier chunks are answered ok.
// proto::max_cell_key_revocations_size; hull/cell_keys.cpp pins them equal.
inline constexpr std::uint32_t max_cell_key_transfer = 0x20U + (1024U * 0x10U) + 64U;

struct CellKeyChunk {
    std::uint32_t total{0};
    std::uint32_t offset{0};
    std::uint16_t len{0};
    std::array<std::byte, max_standing_chunk> bytes{};

    [[nodiscard]] auto chunk_bytes() const noexcept -> std::span<const std::byte> {
        return std::span{bytes}.first(std::min<std::size_t>(len, max_standing_chunk));
    }
    friend auto operator==(const CellKeyChunk&, const CellKeyChunk&) -> bool = default;
};

// STANDING_START: generation u64 | index u16 | rsvd [6]  (16 bytes)
// Starts entry `index` of the standing set hull holds, which must be the
// set at `generation` (non-zero). index < max_standing_index.
// proto::max_standing_instances; hull/standing_starts.cpp pins them equal.
inline constexpr std::uint16_t max_standing_index = 16;

struct StandingStart {
    std::uint64_t generation{0};
    std::uint16_t index{0};
    friend auto operator==(const StandingStart&, const StandingStart&) -> bool = default;
};

// ---- Response body --------------------------------------------------------

// Values are part of the wire protocol: never renumber.
enum class Status : std::uint16_t {
    ok = 0,
    accepted = 1,  // long operation started; completion is reported by event
    bad_signature = 2,
    stale_sequence = 3,
    malformed = 4,
    unknown_vm = 5,
    unknown_device = 6,
    unknown_volume = 7,
    insufficient_resources = 8,
    conflict = 9,  // e.g. the device is already assigned
    timed_out = 10,
    internal_error = 11,
    unsupported = 12,
    wrong_server = 13,  // the command names another server (protocol v3 server_id)
    // helm's answer to a DETACH_VOLUME under `wait` whose guest did not
    // release the function in time: it stays attached and serving. hull
    // never sends it, so a response carrying it is malformed.
    busy = 14,
    // helm's refusal of host_power `on` on a BlueField card, whose helm
    // runs only while the host does (proto::CommandStatus). hull never
    // sends it either.
    use_redfish_driver = 15,
};

inline constexpr std::size_t response_fixed_size = 12;
inline constexpr std::size_t max_response_payload = max_body - response_fixed_size;

// RESPONSE: in_reply_to u64 | command u16 | status u16 | payload
// in_reply_to is the command's sequence number and command its type. A
// payload is allowed only on an `ok` reply to LIST_VMS or VM_STATUS; its
// format belongs to those commands and is decoded by their callers.
struct Response {
    std::uint64_t in_reply_to{0};
    Type command{Type::list_vms};
    Status status{Status::ok};
    std::uint8_t payload_len{0};
    std::array<std::byte, max_response_payload> payload{};

    [[nodiscard]] auto payload_bytes() const noexcept -> std::span<const std::byte> {
        return std::span{payload}.first(payload_len);
    }
    friend auto operator==(const Response&, const Response&) -> bool = default;
};

// ---- LIST_VMS and VM_STATUS payloads ---------------------------------------
//
// hull's `ok` answers to the two query commands (hull-host-agent task 8).
// Both are snapshots of hull's own view; helm's inventory remains the
// controller's main source.

// Values are part of the wire protocol: never renumber.
enum class VmRunState : std::uint8_t {
    created = 1,  // the VMM is up and holds the VM's configuration; not booted
    running = 2,  // booted
};

// VM_STATUS payload: vm_id u64 | state u8 | devices u8 | vcpus u16 |
// hugepages u32  (16 bytes). devices counts the functions hull has given
// the VM; hugepages is its memory in 1 GiB pages.
inline constexpr std::size_t vm_status_payload_size = 16;

struct VmStatusInfo {
    std::uint64_t vm_id{0};
    VmRunState state{VmRunState::created};
    std::uint8_t devices{0};
    std::uint16_t vcpus{0};
    std::uint32_t hugepages{0};
    friend auto operator==(const VmStatusInfo&, const VmStatusInfo&) -> bool = default;
};

// LIST_VMS payload: total u16 | count u16 | rsvd u32 | vm_id u64 x count.
// The IDs are strictly ascending, non-zero, and the lowest `count` of the
// `total` VMs hull runs; count < total says the list was cut to fit the
// slot (at most max_listed_vms IDs).
inline constexpr std::size_t vm_list_fixed_size = 8;
inline constexpr std::size_t max_listed_vms =
    (max_response_payload - vm_list_fixed_size) / sizeof(std::uint64_t);

struct VmList {
    std::uint16_t total{0};
    std::vector<std::uint64_t> vm_ids;
    friend auto operator==(const VmList&, const VmList&) -> bool = default;
};

[[nodiscard]] auto encode_vm_status_payload(const VmStatusInfo& info) -> std::vector<std::byte>;
[[nodiscard]] auto decode_vm_status_payload(std::span<const std::byte> payload) noexcept
    -> std::expected<VmStatusInfo, BodyError>;
// Encodes the lowest max_listed_vms of `vm_ids` (which must be strictly
// ascending and non-zero) with total = vm_ids.size().
[[nodiscard]] auto encode_vm_list_payload(std::span<const std::uint64_t> vm_ids)
    -> std::vector<std::byte>;
[[nodiscard]] auto decode_vm_list_payload(std::span<const std::byte> payload)
    -> std::expected<VmList, BodyError>;

// ---- Event bodies ---------------------------------------------------------

enum class ExitReason : std::uint8_t {
    guest_shutdown = 1,  // the guest powered off
    guest_fault = 2,     // triple fault, panic notifier, watchdog
    vmm_failure = 3,     // the VMM process died or was killed
};

// VM_EXITED: vm_id u64 | exit_status u32 | reason u8 | rsvd u8  (14 bytes)
// Sent for an exit hull did not cause (hull-host-agent Requirement 6.4).
struct VmExited {
    std::uint64_t vm_id{0};
    std::uint32_t exit_status{0};
    ExitReason reason{ExitReason::guest_shutdown};
    friend auto operator==(const VmExited&, const VmExited&) -> bool = default;
};

enum class ResetResult : std::uint8_t {
    ok = 0,
    failed = 1,  // helm moves the function to faulted (Requirement 3.4)
};

// DEVICE_RELEASED: vm_id u64 | device (4) | reset u8 | rsvd u8  (14 bytes)
// vm_id is the VM that held the function.
struct DeviceReleased {
    std::uint64_t vm_id{0};
    DeviceRef device;
    ResetResult reset{ResetResult::ok};
    friend auto operator==(const DeviceReleased&, const DeviceReleased&) -> bool = default;
};

enum class FaultCode : std::uint16_t {
    iommu_fault = 1,
    machine_check = 2,
    agent_restarted = 3,
    device_lost = 4,  // a function vanished or stopped responding
    resources_exhausted = 5,
};

inline constexpr std::uint8_t no_slot = 0xFF;

// HOST_FAULT: code u16 | slot u8 | rsvd u8 | detail u64  (12 bytes)
// slot is the backplane slot involved, or 0xFF for none; detail is
// fault-specific (e.g. the faulting IOVA) and opaque to the codec.
struct HostFault {
    FaultCode code{FaultCode::iommu_fault};
    std::uint8_t slot{no_slot};
    std::uint64_t detail{0};
    friend auto operator==(const HostFault&, const HostFault&) -> bool = default;
};

enum class ScrubResult : std::uint8_t {
    ok = 0,
    failed = 1,
};

// SCRUB_DONE (reserved for GPU scrub): device (4) | result u8 | rsvd u8
// (6 bytes). device.type must be gpu_whole or gpu_vf.
struct ScrubDone {
    DeviceRef device;
    ScrubResult result{ScrubResult::ok};
    friend auto operator==(const ScrubDone&, const ScrubDone&) -> bool = default;
};

// BOOT_RELEASED: boot_epoch u64 (8 bytes), never 0. hull's agent sends it
// once, right after HOST_FAULT agent_restarted, when hull-init read its
// provisioning frame from helm's boot function and has unbound the
// function from the host (.kiro/specs/server-provisioning/ Requirement
// 4.2, design "Releasing the boot function"). boot_epoch is the frame's,
// so helm acts only on the release of the boot it filled the function for.
struct BootReleased {
    std::uint64_t boot_epoch{0};
    friend auto operator==(const BootReleased&, const BootReleased&) -> bool = default;
};

// PROVISIONED: boot_epoch u64 (never 0) | sha256 [32] (never all zero)
// (40 bytes). On a `kvm` host whose hull asked helm for its provisioning
// frame (.kiro/specs/hull-host-agent/ Requirement 12.3, task 13): hull
// sends it after it extended PCR 15 with the frame's SHA-256, on every
// connection of the active helm guest, right after HOST_FAULT
// agent_restarted. It tells helm that PCR 15 is final for this boot, so
// helm checks the digest against the frame it sent and renews its
// attestation: kythira metal then records this boot's PCR 15.
inline constexpr std::size_t provisioned_body_len = 40;

struct Provisioned {
    std::uint64_t boot_epoch{0};
    std::array<std::byte, 32> sha256{};
    friend auto operator==(const Provisioned&, const Provisioned&) -> bool = default;
};

// HOST_POWER: one proto::HostPower frame, exactly proto::host_power_size
// (0x60) bytes, signature included. HELM_GROUP: one proto::HelmGroup
// frame, exactly proto::helm_group_size (0x80) bytes. Each must decode
// strictly as its record; the signature is not checked here.
inline constexpr std::size_t host_power_body_len = 0x60;
inline constexpr std::size_t helm_group_body_len = 0x80;

struct HostPowerRelay {
    std::array<std::byte, host_power_body_len> frame{};
    friend auto operator==(const HostPowerRelay&, const HostPowerRelay&) -> bool = default;
};

struct HelmGroupRelay {
    std::array<std::byte, helm_group_body_len> frame{};
    friend auto operator==(const HelmGroupRelay&, const HelmGroupRelay&) -> bool = default;
};

// HELM_DISK_BOOT: op u8 | slot u8 | rsvd [6] (zero). Slots are numbered
// as proto::CardSlot (1 = a, 2 = b); `read` takes slot 0.
// hull answers `ok` with a HelmDiskBootState payload for every op, the
// entries as they are after it, `unsupported` off kvm or without UEFI
// variables, and `internal_error` if the entries are missing or a write
// failed.
inline constexpr std::size_t helm_disk_boot_body_len = 8;

enum class HelmDiskBootOp : std::uint8_t {
    read = 0,
    arm_next = 1,      // BootNext = the slot's entry: one try at the next boot
    make_primary = 2,  // the slot's entry first of the two in BootOrder
};

struct HelmDiskBoot {
    HelmDiskBootOp op{HelmDiskBootOp::read};
    std::uint8_t slot{0};  // proto::CardSlot, 0 for read
    friend auto operator==(const HelmDiskBoot&, const HelmDiskBoot&) -> bool = default;
};

// The planned handover (helm-kvm-guests Requirement 10.6, task 5b;
// design "Planned handover"). hull cannot read the helm disk, so a
// helm_group record naming a standby image hull does not hold has hull
// ask the active guest for it, and once a standby runs on it hull asks
// the active guest to hand over:
//
// HANDOVER_ASKED (event): op u8 (HandoverAsk) | rsvd [7] | image [32]
// (40 bytes). `send_image`: stream the helm_guest image with this digest
// to hull on vsock port helm_image_vsock_port (helm/image_stream.hpp).
// `hand_over`: a standby on `image` is up; flush the store, close the
// links and send HELM_HANDOVER.
//
// HELM_HANDOVER (helm command): op u8 (1 ready) | rsvd [7] | image [32]
// (40 bytes), the image of the standby it hands to. hull answers `ok`
// and stops the guest that sent it; `conflict` if no handover to that
// image is waiting; `unsupported` off kvm.
inline constexpr std::size_t handover_body_len = 40;

enum class HandoverAsk : std::uint8_t {
    send_image = 1,
    hand_over = 2,
};

struct HandoverAsked {
    HandoverAsk op{HandoverAsk::send_image};
    std::array<std::byte, 32> image{};
    friend auto operator==(const HandoverAsked&, const HandoverAsked&) -> bool = default;
};

inline constexpr std::uint8_t helm_handover_ready = 1;

struct HelmHandover {
    std::array<std::byte, 32> image{};
    friend auto operator==(const HelmHandover&, const HelmHandover&) -> bool = default;
};

// running u8 (BootCurrent's slot) | primary u8 | next u8 (0: no
// BootNext, or one naming neither slot) | rsvd u8 (zero).
// Slots as above.
inline constexpr std::size_t helm_disk_boot_state_len = 4;
inline constexpr std::uint8_t helm_disk_no_next = 0;

struct HelmDiskBootState {
    std::uint8_t running{1};
    std::uint8_t primary{1};
    std::uint8_t next{helm_disk_no_next};
    friend auto operator==(const HelmDiskBootState&, const HelmDiskBootState&) -> bool = default;
};

[[nodiscard]] auto encode_helm_disk_boot_state(const HelmDiskBootState& s)
    -> std::array<std::byte, helm_disk_boot_state_len>;
[[nodiscard]] auto decode_helm_disk_boot_state(std::span<const std::byte> payload) noexcept
    -> std::expected<HelmDiskBootState, BodyError>;

// VM_CENSUS: from_vm u64 (bluefield2-control-card task 12, Requirement
// 8.5). helm's own question, after it restarted in place under running
// guests: which VMs hull runs, with their sizes, so helm adopts the
// functions its roles still hold for them instead of cleaning those.
// hull answers `ok` with a VmCensusPage payload: the VMs from from_vm on,
// ascending, at most max_census_vms; `more` 1 says to ask again from the
// last ID + 1. Taken at any time.
inline constexpr std::size_t vm_census_body_len = 8;
inline constexpr std::size_t vm_census_fixed_size = 8;
inline constexpr std::size_t vm_census_entry_size = 16;
inline constexpr std::size_t max_census_vms = 8;

struct VmCensus {
    std::uint64_t from_vm{0};
    friend auto operator==(const VmCensus&, const VmCensus&) -> bool = default;
};

// One VM: vm_id u64 | vcpus u16 | rsvd u16 | hugepages u32 (1 GiB pages).
struct CensusVm {
    std::uint64_t vm_id{0};
    std::uint16_t vcpus{0};
    std::uint32_t hugepages{0};
    friend auto operator==(const CensusVm&, const CensusVm&) -> bool = default;
};

// count u8 | more u8 | rsvd [6] | count x CensusVm, IDs non-zero, strictly
// ascending and at or above the request's from_vm.
struct VmCensusPage {
    std::vector<CensusVm> vms;
    bool more{false};
    friend auto operator==(const VmCensusPage&, const VmCensusPage&) -> bool = default;
};

// The page of `vms` (ascending by ID) from `from_vm` on, as hull answers.
[[nodiscard]] auto census_page(std::span<const CensusVm> vms, std::uint64_t from_vm)
    -> VmCensusPage;
[[nodiscard]] auto encode_vm_census_page(const VmCensusPage& page) -> std::vector<std::byte>;
// `from_vm` is the request's: an entry below it is refused.
[[nodiscard]] auto decode_vm_census_page(std::span<const std::byte> payload, std::uint64_t from_vm)
    -> std::expected<VmCensusPage, BodyError>;

// ISCSI_BOOT: vm_id u64 | volume_id u64 | secret [16] | peer_secret [16]
// (48 bytes; storage-vm-nvme task 17d, Requirement 14.4). helm's own
// command, after the ATTACH_VOLUME that attached volume_id to vm_id as
// iSCSI at a target function: the CHAP secret the guest logs in with and
// the one the target answers mutual CHAP with, each 16 characters of
// [A-Za-z0-9], as helm drew them (helm/target_credentials.hpp). Everything
// else a login needs is fixed by the two IDs (proto/storage_target.hpp,
// helm's initiator_name), so hull derives it. If that attachment was the
// VM's first storage function and the VM has not booted, it is the boot
// volume: hull hands the guest firmware its iSCSI settings
// (proto/iscsi_boot.hpp) and boots the VM, answering ok. A VM that is
// already running, or whose boot volume is another, is `conflict`, an
// unknown VM `unknown_vm`; either way nothing changes.
//
// It needs no controller signature: it gives the guest only what helm
// already decides, since helm draws the logins and tells the target
// itself who may log in, and it can start no VM the controller did not
// create and attach.
inline constexpr std::size_t iscsi_boot_body_len = 48;
inline constexpr std::size_t iscsi_boot_secret_size = 16;

struct IScsiBoot {
    std::uint64_t vm_id{0};
    std::uint64_t volume_id{0};
    std::array<char, iscsi_boot_secret_size> secret{};
    std::array<char, iscsi_boot_secret_size> peer_secret{};
    friend auto operator==(const IScsiBoot&, const IScsiBoot&) -> bool = default;
};

// ---- SERVICE_VM ------------------------------------------------------------
//
// A storage host's khold or S3 service VM (.kiro/specs/hull-host-agent/
// Requirement 11.4-11.6, task 12). A signed command like any other: the
// controller decides when a service VM stops, starts or is sanitized
// (kythira metal's drive_sanitizer, a layout change, decommission), helm
// only relays it.
//
// SERVICE_VM: op u8 | service u8 (proto::ServiceKind) | rsvd [6] (zero)
//
//   status    the service VM's state, nothing changes
//   stop      kill it and keep it down (no restart) until start; its
//             devices stay held
//   start     start a stopped one (or one waiting out its restart
//             backoff) now, with its restart count kept
//   sanitize  stop it, then run NVMe Sanitize on each of its drives (crypto
//             erase, else block erase, overwrite only when neither is
//             supported); one DRIVE_SANITIZED event per drive as each
//             finishes. The VM stays stopped afterwards: what follows a
//             sanitize is a layout change or decommission, which reboots
//             the host.
//
// hull answers `ok` with a ServiceVmState payload (the state after the
// command took effect, so `sanitizing` for a sanitize), `not_found` for a
// service with no service VM on this host, `conflict` for start or
// sanitize while a sanitize runs, and `unsupported` off a storage host.
inline constexpr std::size_t service_vm_body_len = 8;

enum class ServiceVmOp : std::uint8_t {
    status = 0,
    stop = 1,
    start = 2,
    sanitize = 3,
};

struct ServiceVmCommand {
    ServiceVmOp op{ServiceVmOp::status};
    std::uint8_t service{1};  // proto::ServiceKind
    friend auto operator==(const ServiceVmCommand&, const ServiceVmCommand&) -> bool = default;
};

// Values are part of the wire protocol: never renumber.
enum class ServiceVmRunState : std::uint8_t {
    running = 1,     // its VMM is up
    restarting = 2,  // it exited or was fenced; hull starts it after a backoff
    stopped = 3,     // a stop (or a finished sanitize) keeps it down
    sanitizing = 4,  // its drives are being sanitized
};

// service u8 | state u8 | restarts u16 (since boot, saturating) |
// drives u8 | rsvd [3] (zero)
inline constexpr std::size_t service_vm_state_len = 8;

struct ServiceVmState {
    std::uint8_t service{1};  // proto::ServiceKind
    ServiceVmRunState state{ServiceVmRunState::running};
    std::uint16_t restarts{0};
    std::uint8_t drives{0};
    friend auto operator==(const ServiceVmState&, const ServiceVmState&) -> bool = default;
};

[[nodiscard]] auto encode_service_vm_state(const ServiceVmState& s)
    -> std::array<std::byte, service_vm_state_len>;
[[nodiscard]] auto decode_service_vm_state(std::span<const std::byte> payload) noexcept
    -> std::expected<ServiceVmState, BodyError>;

// DRIVE_SANITIZED: service u8 | result u8 | action u8 | slot u8 |
// serial [20] (the drive's Identify SN, ASCII, padded with spaces)
// (24 bytes). `action` is the last Sanitize action run
// (oar::blk::SanitizeAction: 2 block erase, 3 overwrite, 4 crypto erase),
// or 0 when none could be. `service` is a service VM's proto::ServiceKind,
// or sanitized_direct_drive (0) for a direct drive (storage-vm-nvme
// Requirement 20.3), whose backplane slot is then `slot`; a service VM's
// event has slot 0 (it was a reserved byte).
inline constexpr std::size_t drive_serial_size = 20;
inline constexpr std::size_t drive_sanitized_body_len = 4 + drive_serial_size;

// Values are part of the wire protocol: never renumber.
enum class SanitizeResult : std::uint8_t {
    ok = 0,
    failed = 1,       // the drive reported the sanitize failed, or did not finish
    unsupported = 2,  // the drive supports no sanitize action
    unreachable = 3,  // the drive's admin queue could not be used
};

inline constexpr std::uint8_t sanitized_direct_drive = 0;

struct DriveSanitized {
    std::uint8_t service{1};  // proto::ServiceKind, or sanitized_direct_drive
    std::uint8_t slot{0};     // a direct drive's slot; 0 for a service VM's
    SanitizeResult result{SanitizeResult::ok};
    std::uint8_t action{0};
    std::array<std::byte, drive_serial_size> serial{};
    friend auto operator==(const DriveSanitized&, const DriveSanitized&) -> bool = default;
};

// The serial field for `serial`: its first 20 bytes, padded with spaces.
[[nodiscard]] auto drive_serial_field(std::string_view serial)
    -> std::array<std::byte, drive_serial_size>;

// SERVICE_VM_STATE (hull-host-agent task 12e, Requirement 11.4): hull
// sends one per service VM whenever its state changes and whenever helm's
// mailbox connects, so helm can report each VM with no command.
//   service u8 | state u8 (ServiceVmRunState) | restarts u16 |
//   drives u8 | split u8 (the host's socket split, proto/service_vm.hpp) |
//   cpus u8 (pinned, non-zero) | rsvd u8 | memory_mib u32 (non-zero) |
//   rsvd u32 | network [16] (its storage network function's PCI address:
//   printable ASCII, non-empty, padded with zero bytes)
// (32 bytes).
inline constexpr std::size_t service_vm_network_size = 16;
inline constexpr std::size_t service_vm_state_event_len = 16 + service_vm_network_size;

struct ServiceVmStateEvent {
    std::uint8_t service{1};  // proto::ServiceKind
    ServiceVmRunState state{ServiceVmRunState::running};
    std::uint16_t restarts{0};
    std::uint8_t drives{0};
    std::uint8_t split{0};
    std::uint8_t cpus{1};
    std::uint32_t memory_mib{1};
    std::array<std::byte, service_vm_network_size> network{};
    friend auto operator==(const ServiceVmStateEvent&, const ServiceVmStateEvent&)
        -> bool = default;
};

// The network field for a PCI address: its first 16 bytes, zero padded.
[[nodiscard]] auto service_vm_network_field(std::string_view bdf)
    -> std::array<std::byte, service_vm_network_size>;

// DIRECT_DRIVE (storage-vm-nvme Requirement 20.4): hull sends one per
// direct drive whenever its state changes and, for every drive, whenever
// helm's mailbox connects, so helm can put the drives in its pool, report
// them in capacity and set hardware_identity's direct_drive bit.
//   slot u8 | state u8 (DirectDriveState) | function u16 | rsvd u32 |
//   size_bytes u64 (Identify Controller TNVMCAP; 0 when the drive does not
//   report it) | serial [20] | firmware [8] | model [40] (Identify
//   Controller SN, FR and MN: printable ASCII, padded with spaces)
// (84 bytes).
inline constexpr std::size_t drive_firmware_size = 8;
inline constexpr std::size_t drive_model_size = 40;
inline constexpr std::size_t direct_drive_event_len =
    16 + drive_serial_size + drive_firmware_size + drive_model_size;

// Values are part of the wire protocol: never renumber.
enum class DirectDriveState : std::uint8_t {
    ready = 1,       // clean, in the pool: CREATE_VM may name it
    in_use = 2,      // a VM holds it
    sanitizing = 3,  // hull is sanitizing it (at boot, or after its VM)
    held = 4,        // its sanitize or firmware check failed: never handed out again this boot
};

struct DirectDriveEvent {
    std::uint8_t slot{0};
    DirectDriveState state{DirectDriveState::ready};
    std::uint16_t function{0};
    std::uint64_t size_bytes{0};
    std::array<std::byte, drive_serial_size> serial{};
    std::array<std::byte, drive_firmware_size> firmware{};
    std::array<std::byte, drive_model_size> model{};
    friend auto operator==(const DirectDriveEvent&, const DirectDriveEvent&) -> bool = default;
};

// HELM_GROUP_STATUS (helm-kvm-guests Requirement 10.8, task 5b): the
// STANDING_CHUNK layout and chunk rules, carrying one helm_group_status
// report body (proto/report.hpp, kind 41) of up to
// proto::max_helm_group_status_size (192) bytes, more than one slot
// holds, so it takes two pieces at most. hull sends the whole body,
// offset 0 first and each piece right after the last, whenever the
// group's state changes and after each connection of the active guest;
// helm reports it once the last piece arrives and drops a body whose
// pieces do not follow on. An event: nothing answers it.
inline constexpr std::uint32_t max_helm_group_status_transfer = 192;

struct HelmGroupStatusChunk {
    std::uint32_t total{0};
    std::uint32_t offset{0};
    std::uint16_t len{0};
    std::array<std::byte, max_standing_chunk> bytes{};

    [[nodiscard]] auto chunk_bytes() const noexcept -> std::span<const std::byte> {
        return std::span{bytes}.first(std::min<std::size_t>(len, max_standing_chunk));
    }
    friend auto operator==(const HelmGroupStatusChunk&, const HelmGroupStatusChunk&)
        -> bool = default;
};

// The pieces of `body` (1 to max_helm_group_status_transfer bytes) in
// the order hull sends them; empty for a body outside those sizes.
[[nodiscard]] auto helm_group_status_chunks(std::span<const std::byte> body)
    -> std::vector<HelmGroupStatusChunk>;

// A space-padded NVMe text field of N bytes: the first N characters of
// `text`, non-printables as '?'.
template<std::size_t N>
[[nodiscard]] auto drive_text_field(std::string_view text) -> std::array<std::byte, N> {
    std::array<std::byte, N> out{};
    out.fill(std::byte{' '});
    for (std::size_t i = 0; i < N && i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        out[i] = std::byte{c >= 0x20 && c <= 0x7E ? c : static_cast<unsigned char>('?')};
    }
    return out;
}

// ---- Any body -------------------------------------------------------------

using Body =
    std::variant<ListVms, VmStatus, CreateVm, DestroyVm, AttachDevice, DetachDevice, CreateVolume,
                 DeleteVolume, AttachVolume, DetachVolume, RewrapVolume, WithdrawDetach,
                 CreateNetwork, DeleteNetwork, Response, VmExited, DeviceReleased, HostFault,
                 ScrubDone, BootReleased, ConvertVolume, StandingChunk, StandingStart, CellKeyChunk,
                 HostPowerRelay, HelmGroupRelay, HelmDiskBoot, VmCensus, IScsiBoot,
                 ServiceVmCommand, DriveSanitized, ServiceVmStateEvent, Provisioned,
                 DirectDriveEvent, HelmGroupStatusChunk, HandoverAsked, HelmHandover>;

// Decodes and validates the body of any message according to its type.
[[nodiscard]] auto decode_body(const Message& msg) noexcept -> std::expected<Body, BodyError>;

// The message type a body travels under.
[[nodiscard]] auto type_of(const Body& body) noexcept -> Type;

// Encodes a body to its wire bytes. Does not validate: a body that decode_body
// would reject encodes to bytes that decode_body rejects. For every body that
// decode_body accepts, encode_body(*decode_body(msg)) == msg.body_bytes().
[[nodiscard]] auto encode_body(const Body& body) -> std::vector<std::byte>;

}  // namespace ak::helm::mailbox
