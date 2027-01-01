// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/mailbox.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <utility>
#include <variant>

#include "common/wire.hpp"
#include "helm/device_pool.hpp"
#include "proto/helm_group.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/report.hpp"
#include "proto/service_vm.hpp"

namespace ak::helm::mailbox {

namespace {

// The wire's DeviceType and the pool's FunctionType are the same numbering.
static_assert(std::to_underlying(DeviceType::nic_vf) == std::to_underlying(FunctionType::nic_vf));
static_assert(std::to_underlying(DeviceType::blk_fn) == std::to_underlying(FunctionType::blk_fn));
static_assert(std::to_underlying(DeviceType::gpu_whole) ==
              std::to_underlying(FunctionType::gpu_whole));
static_assert(std::to_underlying(DeviceType::gpu_vf) == std::to_underlying(FunctionType::gpu_vf));
static_assert(std::to_underlying(DeviceType::nvme_drive) ==
              std::to_underlying(FunctionType::nvme_drive));
static_assert(direct_drive_event_len == 84);
static_assert(max_helm_group_status_transfer == proto::max_helm_group_status_size);
static_assert(host_power_body_len == proto::host_power_size);
static_assert(helm_group_body_len == proto::helm_group_size);
static_assert(helm_group_body_len <= max_body);

constexpr std::size_t create_vm_body_len = 16;  // with no drives
constexpr std::size_t device_ref_len = 4;
static_assert(create_vm_body_len + device_ref_len * max_vm_direct_drives <= max_body);
constexpr std::size_t destroy_vm_body_len = 9;
constexpr std::uint16_t max_vcpus = 1024;

constexpr std::size_t list_vms_body_len = 0;
constexpr std::size_t vm_status_body_len = 8;
constexpr std::size_t attach_device_body_len = 32;
constexpr std::size_t detach_device_body_len = 16;
constexpr std::size_t create_volume_body_len = 20;
constexpr std::size_t create_image_volume_body_len = create_volume_body_len + 4 + image_name_size;
constexpr std::size_t delete_volume_body_len = 8;
constexpr std::size_t attach_volume_body_len = 20;
constexpr std::size_t attach_volume_interface_body_len = 24;
constexpr std::size_t detach_volume_body_len = 24;
constexpr std::size_t rewrap_volume_body_len = 24;
constexpr std::size_t withdraw_detach_body_len = 20;
constexpr std::size_t convert_volume_body_len = 32;
constexpr std::size_t network_body_len = 4;
constexpr std::size_t vm_exited_body_len = 14;
constexpr std::size_t device_released_body_len = 14;
constexpr std::size_t host_fault_body_len = 12;
constexpr std::size_t scrub_done_body_len = 6;
constexpr std::size_t boot_released_body_len = 8;
constexpr std::size_t standing_start_body_len = 16;
constexpr std::uint8_t reserved_byte = 0;

constexpr auto known_type(std::uint16_t raw) noexcept -> bool {
    switch (static_cast<Type>(raw)) {
        case Type::create_vm:
        case Type::destroy_vm:
        case Type::list_vms:
        case Type::vm_status:
        case Type::attach_device:
        case Type::detach_device:
        case Type::create_volume:
        case Type::delete_volume:
        case Type::attach_volume:
        case Type::detach_volume:
        case Type::rewrap_volume:
        case Type::withdraw_detach:
        case Type::convert_volume:
        case Type::create_network:
        case Type::delete_network:
        case Type::gpu_vf_config:
        case Type::standing_chunk:
        case Type::standing_start:
        case Type::cell_key_chunk:
        case Type::host_power:
        case Type::helm_group:
        case Type::service_vm:
        case Type::helm_disk_boot:
        case Type::vm_census:
        case Type::iscsi_boot:
        case Type::helm_handover:
        case Type::response:
        case Type::vm_exited:
        case Type::device_released:
        case Type::host_fault:
        case Type::scrub_done:
        case Type::boot_released:
        case Type::drive_sanitized:
        case Type::service_vm_state:
        case Type::provisioned:
        case Type::direct_drive:
        case Type::helm_group_status:
        case Type::handover_asked:
            return true;
    }
    return false;
}

// Controller commands must name their signing key; helm's own commands,
// responses and events are unsigned and must not.
auto key_id_fits(Type type, KeyId key_id) noexcept -> bool {
    return is_command(type) && !is_helm_command(type) ? key_id != no_key_id : key_id == no_key_id;
}

// Commands must name the server they are for; unsigned messages must not.
auto server_id_fits(Type type, ServerId server_id) noexcept -> bool {
    return is_command(type) ? server_id != no_server_id : server_id == no_server_id;
}

auto all_zero(std::span<const std::byte> b) noexcept -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

// ---- Field readers and validators ---------------------------------------
//
// Body decoders check body_len against the fixed size first, so every read
// below is in bounds; the dereferences cannot fail.

auto read_device(wire::Reader& r) noexcept -> std::optional<DeviceRef> {
    DeviceRef d;
    d.slot = *r.u8();
    const std::uint8_t type = *r.u8();
    d.function = *r.le16();
    switch (static_cast<DeviceType>(type)) {
        case DeviceType::nic_vf:
        case DeviceType::blk_fn:
        case DeviceType::gpu_whole:
        case DeviceType::gpu_vf:
        case DeviceType::nvme_drive:
            d.type = static_cast<DeviceType>(type);
            return d;
    }
    return std::nullopt;
}

auto write_device(wire::Writer& w, const DeviceRef& d) -> void {
    w.u8(d.slot);
    w.u8(std::to_underlying(d.type));
    w.le16(d.function);
}

// DETACH_DEVICE: force or destroy_vm.
constexpr auto valid_policy(std::uint8_t raw) noexcept -> bool {
    return raw == std::to_underlying(DetachPolicy::force) ||
           raw == std::to_underlying(DetachPolicy::destroy_vm);
}

// DETACH_VOLUME also takes wait (cooperative detach).
constexpr auto valid_volume_policy(std::uint8_t raw) noexcept -> bool {
    return valid_policy(raw) || raw == std::to_underlying(DetachPolicy::wait);
}

constexpr auto valid_timeout(std::uint16_t t) noexcept -> bool {
    return t != 0 && t <= max_detach_timeout_s;
}

constexpr auto valid_vni(std::uint32_t vni) noexcept -> bool {
    return vni != 0 && vni <= max_vni;
}

// A guest NIC's MAC: unicast (I/G bit clear) and locally administered (U/L
// bit set), so it can never collide with a vendor-assigned address.
constexpr std::byte mac_multicast_bit{0x01};
constexpr std::byte mac_local_bit{0x02};

auto valid_nic_mac(const Mac& mac) noexcept -> bool {
    return (mac[0] & mac_multicast_bit) == std::byte{0} && (mac[0] & mac_local_bit) != std::byte{0};
}

constexpr auto is_gpu(DeviceType t) noexcept -> bool {
    return t == DeviceType::gpu_whole || t == DeviceType::gpu_vf;
}

constexpr auto valid_status(std::uint16_t raw) noexcept -> bool {
    return raw <= std::to_underlying(Status::wrong_server);
}

constexpr auto takes_payload(Type command) noexcept -> bool {
    return command == Type::list_vms || command == Type::vm_status ||
           command == Type::helm_disk_boot || command == Type::vm_census ||
           command == Type::service_vm;
}

auto invalid() noexcept -> std::unexpected<BodyError> {
    return std::unexpected(BodyError::invalid_field);
}

// Checks the type and exact length shared by every fixed-size body.
auto check_shape(const Message& msg, Type type, std::size_t len) noexcept
    -> std::expected<wire::Reader, BodyError> {
    if (msg.header.type != type) {
        return std::unexpected(BodyError::wrong_type);
    }
    if (msg.header.body_len != len) {
        return std::unexpected(BodyError::wrong_length);
    }
    return wire::Reader{msg.body_bytes()};
}

// ---- Per-type decoders ----------------------------------------------------

auto decode_list_vms(const Message& msg) noexcept -> std::expected<ListVms, BodyError> {
    return check_shape(msg, Type::list_vms, list_vms_body_len).transform([](auto&&) {
        return ListVms{};
    });
}

auto decode_vm_status(const Message& msg) noexcept -> std::expected<VmStatus, BodyError> {
    auto r = check_shape(msg, Type::vm_status, vm_status_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    VmStatus out{.vm_id = *r->le64()};
    if (out.vm_id == 0) {
        return invalid();
    }
    return out;
}

auto decode_attach_device(const Message& msg) noexcept -> std::expected<AttachDevice, BodyError> {
    auto r = check_shape(msg, Type::attach_device, attach_device_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    AttachDevice out;
    out.vm_id = *r->le64();
    const auto dev = read_device(*r);
    out.vni = *r->le32();
    out.nic_id = *r->le64();
    const auto mac = *r->bytes(out.mac.size());
    std::ranges::copy(mac, out.mac.begin());
    const std::uint16_t rsvd = *r->le16();
    // A direct drive comes only with CREATE_VM (storage-vm-nvme Requirement
    // 20.2), and a storage function only with ATTACH_VOLUME.
    if (out.vm_id == 0 || !dev || dev->type == DeviceType::blk_fn ||
        dev->type == DeviceType::nvme_drive || rsvd != 0) {
        return invalid();
    }
    out.device = *dev;
    const bool nic_fields_ok = out.device.type == DeviceType::nic_vf
                                   ? valid_vni(out.vni) && out.nic_id != 0 && valid_nic_mac(out.mac)
                                   : out.vni == 0 && out.nic_id == 0 && all_zero(out.mac);
    if (!nic_fields_ok) {
        return invalid();
    }
    return out;
}

auto decode_detach_device(const Message& msg) noexcept -> std::expected<DetachDevice, BodyError> {
    auto r = check_shape(msg, Type::detach_device, detach_device_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    DetachDevice out;
    out.vm_id = *r->le64();
    const auto dev = read_device(*r);
    out.timeout_s = *r->le16();
    const std::uint8_t policy = *r->u8();
    const std::uint8_t rsvd = *r->u8();
    if (out.vm_id == 0 || !dev || dev->type == DeviceType::blk_fn ||
        dev->type == DeviceType::nvme_drive || !valid_timeout(out.timeout_s) ||
        !valid_policy(policy) || rsvd != reserved_byte) {
        return invalid();
    }
    out.device = *dev;
    out.policy = static_cast<DetachPolicy>(policy);
    return out;
}

auto decode_create_volume(const Message& msg) noexcept -> std::expected<CreateVolume, BodyError> {
    // Two shapes: a disk volume, or one with an image source.
    const bool image = msg.header.type == Type::create_volume &&
                       msg.header.body_len == create_image_volume_body_len;
    auto r = check_shape(msg, Type::create_volume,
                         image ? create_image_volume_body_len : create_volume_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    CreateVolume out;
    out.volume_id = *r->le64();
    out.owner_vm = *r->le64();
    out.size_gib = *r->le32();
    if (out.volume_id == 0 || out.owner_vm == 0 || out.size_gib == 0 ||
        out.size_gib > max_volume_gib) {
        return invalid();
    }
    if (image) {
        out.image_store = *r->le16();
        const auto rsvd = *r->le16();
        const auto name = *r->bytes(image_name_size);
        std::ranges::copy(name, out.image_name.begin());
        if (out.image_store == 0 || rsvd != 0 || all_zero(out.image_name)) {
            return invalid();
        }
    }
    return out;
}

auto decode_delete_volume(const Message& msg) noexcept -> std::expected<DeleteVolume, BodyError> {
    auto r = check_shape(msg, Type::delete_volume, delete_volume_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    DeleteVolume out{.volume_id = *r->le64()};
    if (out.volume_id == 0) {
        return invalid();
    }
    return out;
}

auto decode_attach_volume(const Message& msg) noexcept -> std::expected<AttachVolume, BodyError> {
    // Two shapes: with the guest interface named, or without.
    const bool named = msg.header.type == Type::attach_volume &&
                       msg.header.body_len == attach_volume_interface_body_len;
    auto r = check_shape(msg, Type::attach_volume,
                         named ? attach_volume_interface_body_len : attach_volume_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    AttachVolume out;
    out.volume_id = *r->le64();
    out.vm_id = *r->le64();
    const auto dev = read_device(*r);
    if (out.volume_id == 0 || out.vm_id == 0 || !dev || dev->type != DeviceType::blk_fn) {
        return invalid();
    }
    out.device = *dev;
    if (named) {
        out.interface = *r->u8();
        const auto rsvd = *r->bytes(3);
        // Named means named: 0 has the 20-byte shape.
        if (out.interface == volume_interface_none || out.interface > volume_interface_iscsi ||
            !all_zero(rsvd)) {
            return invalid();
        }
    }
    return out;
}

auto decode_detach_volume(const Message& msg) noexcept -> std::expected<DetachVolume, BodyError> {
    auto r = check_shape(msg, Type::detach_volume, detach_volume_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    DetachVolume out;
    out.volume_id = *r->le64();
    out.vm_id = *r->le64();
    const auto dev = read_device(*r);
    out.timeout_s = *r->le16();
    const std::uint8_t policy = *r->u8();
    const std::uint8_t rsvd = *r->u8();
    if (out.volume_id == 0 || out.vm_id == 0 || !dev || dev->type != DeviceType::blk_fn ||
        !valid_timeout(out.timeout_s) || !valid_volume_policy(policy) || rsvd != reserved_byte) {
        return invalid();
    }
    out.device = *dev;
    out.policy = static_cast<DetachPolicy>(policy);
    return out;
}

auto decode_withdraw_detach(const Message& msg) noexcept
    -> std::expected<WithdrawDetach, BodyError> {
    auto r = check_shape(msg, Type::withdraw_detach, withdraw_detach_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    WithdrawDetach out;
    out.volume_id = *r->le64();
    out.vm_id = *r->le64();
    const auto dev = read_device(*r);
    if (out.volume_id == 0 || out.vm_id == 0 || !dev || dev->type != DeviceType::blk_fn) {
        return invalid();
    }
    out.device = *dev;
    return out;
}

auto decode_rewrap_volume(const Message& msg) noexcept -> std::expected<RewrapVolume, BodyError> {
    auto r = check_shape(msg, Type::rewrap_volume, rewrap_volume_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    RewrapVolume out;
    out.volume_id = *r->le64();
    out.from_vm = *r->le64();
    out.to_vm = *r->le64();
    if (out.volume_id == 0 || out.from_vm == 0 || out.to_vm == 0 || out.from_vm == out.to_vm) {
        return invalid();
    }
    return out;
}

auto decode_convert_volume(const Message& msg) noexcept -> std::expected<ConvertVolume, BodyError> {
    auto r = check_shape(msg, Type::convert_volume, convert_volume_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    ConvertVolume out;
    out.local_volume_id = *r->le64();
    out.owner_vm = *r->le64();
    out.network_volume_id = *r->le64();
    const std::uint8_t direction = *r->u8();
    const std::uint8_t rsvd8 = *r->u8();
    const std::uint16_t rsvd16 = *r->le16();
    out.mib_per_s = *r->le32();
    if (out.local_volume_id == 0 || out.owner_vm == 0 || out.network_volume_id == 0 ||
        out.local_volume_id == out.network_volume_id ||
        (direction != std::to_underlying(ConvertDirection::to_network) &&
         direction != std::to_underlying(ConvertDirection::to_local)) ||
        rsvd8 != reserved_byte || rsvd16 != 0) {
        return invalid();
    }
    out.direction = static_cast<ConvertDirection>(direction);
    return out;
}

template<typename T>
auto decode_network(const Message& msg, Type type) noexcept -> std::expected<T, BodyError> {
    auto r = check_shape(msg, type, network_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    T out{.vni = *r->le32()};
    if (!valid_vni(out.vni)) {
        return invalid();
    }
    return out;
}

auto decode_response(const Message& msg) noexcept -> std::expected<Response, BodyError> {
    if (msg.header.type != Type::response) {
        return std::unexpected(BodyError::wrong_type);
    }
    if (msg.header.body_len < response_fixed_size) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{msg.body_bytes()};
    Response out;
    out.in_reply_to = *r.le64();
    const std::uint16_t command = *r.le16();
    const std::uint16_t status = *r.le16();
    if (!known_type(command) || !is_command(static_cast<Type>(command)) || !valid_status(status)) {
        return invalid();
    }
    out.command = static_cast<Type>(command);
    out.status = static_cast<Status>(status);
    const auto payload = r.rest();
    if (!payload.empty() && (out.status != Status::ok || !takes_payload(out.command))) {
        return invalid();
    }
    // body_len <= max_body, so the payload fits and its length fits a u8.
    out.payload_len = static_cast<std::uint8_t>(payload.size());
    std::ranges::copy(payload, out.payload.begin());
    return out;
}

auto decode_vm_exited(const Message& msg) noexcept -> std::expected<VmExited, BodyError> {
    auto r = check_shape(msg, Type::vm_exited, vm_exited_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    VmExited out;
    out.vm_id = *r->le64();
    out.exit_status = *r->le32();
    const std::uint8_t reason = *r->u8();
    const std::uint8_t rsvd = *r->u8();
    const bool known_reason = reason >= std::to_underlying(ExitReason::guest_shutdown) &&
                              reason <= std::to_underlying(ExitReason::vmm_failure);
    if (out.vm_id == 0 || !known_reason || rsvd != reserved_byte) {
        return invalid();
    }
    out.reason = static_cast<ExitReason>(reason);
    return out;
}

auto decode_device_released(const Message& msg) noexcept
    -> std::expected<DeviceReleased, BodyError> {
    auto r = check_shape(msg, Type::device_released, device_released_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    DeviceReleased out;
    out.vm_id = *r->le64();
    const auto dev = read_device(*r);
    const std::uint8_t reset = *r->u8();
    const std::uint8_t rsvd = *r->u8();
    if (out.vm_id == 0 || !dev || reset > std::to_underlying(ResetResult::failed) ||
        rsvd != reserved_byte) {
        return invalid();
    }
    out.device = *dev;
    out.reset = static_cast<ResetResult>(reset);
    return out;
}

auto decode_host_fault(const Message& msg) noexcept -> std::expected<HostFault, BodyError> {
    auto r = check_shape(msg, Type::host_fault, host_fault_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    HostFault out;
    const std::uint16_t code = *r->le16();
    out.slot = *r->u8();
    const std::uint8_t rsvd = *r->u8();
    out.detail = *r->le64();
    const bool known_code = code >= std::to_underlying(FaultCode::iommu_fault) &&
                            code <= std::to_underlying(FaultCode::resources_exhausted);
    if (!known_code || rsvd != reserved_byte) {
        return invalid();
    }
    out.code = static_cast<FaultCode>(code);
    return out;
}

auto decode_scrub_done(const Message& msg) noexcept -> std::expected<ScrubDone, BodyError> {
    auto r = check_shape(msg, Type::scrub_done, scrub_done_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    ScrubDone out;
    const auto dev = read_device(*r);
    const std::uint8_t result = *r->u8();
    const std::uint8_t rsvd = *r->u8();
    if (!dev || !is_gpu(dev->type) || result > std::to_underlying(ScrubResult::failed) ||
        rsvd != reserved_byte) {
        return invalid();
    }
    out.device = *dev;
    out.result = static_cast<ScrubResult>(result);
    return out;
}

auto decode_provisioned(const Message& msg) noexcept -> std::expected<Provisioned, BodyError> {
    auto r = check_shape(msg, Type::provisioned, provisioned_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    Provisioned out;
    out.boot_epoch = *r->le64();
    std::ranges::copy(*r->bytes(out.sha256.size()), out.sha256.begin());
    if (out.boot_epoch == 0 ||
        std::ranges::all_of(out.sha256, [](std::byte b) { return b == std::byte{0}; })) {
        return invalid();
    }
    return out;
}

auto decode_boot_released(const Message& msg) noexcept -> std::expected<BootReleased, BodyError> {
    auto r = check_shape(msg, Type::boot_released, boot_released_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    BootReleased out;
    out.boot_epoch = *r->le64();
    if (out.boot_epoch == 0) {
        return invalid();
    }
    return out;
}

// STANDING_CHUNK and CELL_KEY_CHUNK share a layout; `max_total` is the
// largest transfer of each.
template<typename Chunk>
auto decode_chunk(const Message& msg, Type type, std::uint32_t max_total) noexcept
    -> std::expected<Chunk, BodyError> {
    if (msg.header.type != type) {
        return std::unexpected(BodyError::wrong_type);
    }
    if (msg.header.body_len <= standing_chunk_fixed_size) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{msg.body_bytes()};
    Chunk out;
    out.total = *r.le32();
    out.offset = *r.le32();
    out.len = *r.le16();
    const std::uint16_t rsvd = *r.le16();
    const auto bytes = r.rest();
    if (bytes.size() != out.len) {
        return std::unexpected(BodyError::wrong_length);
    }
    // len <= max_standing_chunk follows from body_len <= max_body.
    if (rsvd != 0 || out.total == 0 || out.total > max_total || out.offset > out.total ||
        out.len > out.total - out.offset) {
        return invalid();
    }
    std::ranges::copy(bytes, out.bytes.begin());
    return out;
}

auto decode_standing_chunk(const Message& msg) noexcept -> std::expected<StandingChunk, BodyError> {
    return decode_chunk<StandingChunk>(msg, Type::standing_chunk, max_standing_transfer);
}

auto decode_helm_group_status_chunk(const Message& msg) noexcept
    -> std::expected<HelmGroupStatusChunk, BodyError> {
    return decode_chunk<HelmGroupStatusChunk>(msg, Type::helm_group_status,
                                              max_helm_group_status_transfer);
}

auto decode_cell_key_chunk(const Message& msg) noexcept -> std::expected<CellKeyChunk, BodyError> {
    return decode_chunk<CellKeyChunk>(msg, Type::cell_key_chunk, max_cell_key_transfer);
}

auto decode_standing_start(const Message& msg) noexcept -> std::expected<StandingStart, BodyError> {
    auto r = check_shape(msg, Type::standing_start, standing_start_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    StandingStart out;
    out.generation = *r->le64();
    out.index = *r->le16();
    const auto rsvd = *r->bytes(6);
    if (out.generation == 0 || out.index >= max_standing_index || !all_zero(rsvd)) {
        return invalid();
    }
    return out;
}

// HOST_POWER and HELM_GROUP: the body is one whole record, which must
// decode strictly as that record.
template<typename Relay, typename Decode>
auto decode_relay(const Message& msg, Type type, Decode decode) noexcept
    -> std::expected<Relay, BodyError> {
    Relay out;
    auto r = check_shape(msg, type, out.frame.size());
    if (!r) {
        return std::unexpected(r.error());
    }
    std::ranges::copy(msg.body_bytes(), out.frame.begin());
    if (!decode(std::span<const std::byte>{out.frame})) {
        return invalid();
    }
    return out;
}

auto decode_helm_disk_boot(const Message& msg) noexcept -> std::expected<HelmDiskBoot, BodyError> {
    auto r = check_shape(msg, Type::helm_disk_boot, helm_disk_boot_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    const std::uint8_t op = *r->u8();
    const std::uint8_t slot = *r->u8();
    for (int i = 0; i < 6; ++i) {
        if (*r->u8() != 0) {
            return invalid();
        }
    }
    const bool read = op == std::to_underlying(HelmDiskBootOp::read);
    if (op > std::to_underlying(HelmDiskBootOp::make_primary) ||
        (read ? slot != 0 : slot != 1 && slot != 2)) {
        return invalid();
    }
    return HelmDiskBoot{.op = static_cast<HelmDiskBootOp>(op), .slot = slot};
}

// HANDOVER_ASKED and HELM_HANDOVER: op | rsvd [7] | image [32], the
// image never all zero.
auto read_handover(const Message& msg, Type type, std::uint8_t max_op)
    -> std::expected<std::pair<std::uint8_t, std::array<std::byte, 32>>, BodyError> {
    auto r = check_shape(msg, type, handover_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    const std::uint8_t op = *r->u8();
    for (int i = 0; i < 7; ++i) {
        if (*r->u8() != 0) {
            return invalid();
        }
    }
    std::array<std::byte, 32> image{};
    std::ranges::copy(*r->bytes(image.size()), image.begin());
    if (op == 0 || op > max_op || all_zero(image)) {
        return invalid();
    }
    return std::pair{op, image};
}

auto decode_handover_asked(const Message& msg) noexcept -> std::expected<HandoverAsked, BodyError> {
    auto r = read_handover(msg, Type::handover_asked, std::to_underlying(HandoverAsk::hand_over));
    if (!r) {
        return std::unexpected(r.error());
    }
    return HandoverAsked{.op = static_cast<HandoverAsk>(r->first), .image = r->second};
}

auto decode_helm_handover(const Message& msg) noexcept -> std::expected<HelmHandover, BodyError> {
    auto r = read_handover(msg, Type::helm_handover, helm_handover_ready);
    if (!r) {
        return std::unexpected(r.error());
    }
    return HelmHandover{.image = r->second};
}

auto decode_vm_census(const Message& msg) noexcept -> std::expected<VmCensus, BodyError> {
    auto r = check_shape(msg, Type::vm_census, vm_census_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    return VmCensus{.from_vm = *r->le64()};
}

// A CHAP secret as helm draws it: every byte one of [A-Za-z0-9].
auto read_iscsi_secret(wire::Reader& r, std::array<char, iscsi_boot_secret_size>& out) noexcept
    -> bool {
    const auto alnum = [](unsigned char b) {
        return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
    };
    for (auto& c : out) {
        const auto b = static_cast<unsigned char>(*r.u8());
        if (!alnum(b)) {
            return false;
        }
        c = static_cast<char>(b);
    }
    return true;
}

auto decode_iscsi_boot(const Message& msg) noexcept -> std::expected<IScsiBoot, BodyError> {
    auto r = check_shape(msg, Type::iscsi_boot, iscsi_boot_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    IScsiBoot out;
    out.vm_id = *r->le64();
    out.volume_id = *r->le64();
    if (out.vm_id == 0 || out.volume_id == 0 || !read_iscsi_secret(*r, out.secret) ||
        !read_iscsi_secret(*r, out.peer_secret)) {
        return invalid();
    }
    return out;
}

auto decode_service_vm(const Message& msg) noexcept -> std::expected<ServiceVmCommand, BodyError> {
    auto r = check_shape(msg, Type::service_vm, service_vm_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    const std::uint8_t op = *r->u8();
    const std::uint8_t service = *r->u8();
    for (int i = 0; i < 6; ++i) {
        if (*r->u8() != 0) {
            return invalid();
        }
    }
    if (op > std::to_underlying(ServiceVmOp::sanitize) ||
        !proto::known(static_cast<proto::ServiceKind>(service))) {
        return invalid();
    }
    return ServiceVmCommand{.op = static_cast<ServiceVmOp>(op), .service = service};
}

auto decode_drive_sanitized(const Message& msg) noexcept
    -> std::expected<DriveSanitized, BodyError> {
    auto r = check_shape(msg, Type::drive_sanitized, drive_sanitized_body_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    DriveSanitized out;
    out.service = *r->u8();
    const std::uint8_t result = *r->u8();
    out.action = *r->u8();
    out.slot = *r->u8();
    // A service VM's drive has no slot (storage-vm-nvme Requirement 20.3
    // gave the reserved byte to direct drives).
    if (out.service != sanitized_direct_drive && out.slot != 0) {
        return invalid();
    }
    const auto serial = *r->bytes(drive_serial_size);
    std::ranges::copy(serial, out.serial.begin());
    const bool printable = std::ranges::all_of(
        serial, [](std::byte b) { return b >= std::byte{0x20} && b <= std::byte{0x7E}; });
    const bool action = out.action == 0 || (out.action >= 2 && out.action <= 4);
    if ((out.service != sanitized_direct_drive &&
         !proto::known(static_cast<proto::ServiceKind>(out.service))) ||
        result > std::to_underlying(SanitizeResult::unreachable) || !action || !printable ||
        (result == std::to_underlying(SanitizeResult::ok) && out.action == 0)) {
        return invalid();
    }
    out.result = static_cast<SanitizeResult>(result);
    return out;
}

auto printable_text(std::span<const std::byte> field) noexcept -> bool {
    return std::ranges::all_of(
        field, [](std::byte b) { return b >= std::byte{0x20} && b <= std::byte{0x7E}; });
}

auto decode_direct_drive(const Message& msg) noexcept
    -> std::expected<DirectDriveEvent, BodyError> {
    auto r = check_shape(msg, Type::direct_drive, direct_drive_event_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    DirectDriveEvent out;
    out.slot = *r->u8();
    const std::uint8_t state = *r->u8();
    out.function = *r->le16();
    const std::uint32_t rsvd = *r->le32();
    out.size_bytes = *r->le64();
    const auto serial = *r->bytes(drive_serial_size);
    const auto firmware = *r->bytes(drive_firmware_size);
    const auto model = *r->bytes(drive_model_size);
    std::ranges::copy(serial, out.serial.begin());
    std::ranges::copy(firmware, out.firmware.begin());
    std::ranges::copy(model, out.model.begin());
    if (state < std::to_underlying(DirectDriveState::ready) ||
        state > std::to_underlying(DirectDriveState::held) || rsvd != 0 ||
        !printable_text(serial) || !printable_text(firmware) || !printable_text(model)) {
        return invalid();
    }
    out.state = static_cast<DirectDriveState>(state);
    return out;
}

auto decode_service_vm_state_event(const Message& msg) noexcept
    -> std::expected<ServiceVmStateEvent, BodyError> {
    auto r = check_shape(msg, Type::service_vm_state, service_vm_state_event_len);
    if (!r) {
        return std::unexpected(r.error());
    }
    ServiceVmStateEvent out;
    out.service = *r->u8();
    const std::uint8_t state = *r->u8();
    out.restarts = *r->le16();
    out.drives = *r->u8();
    out.split = *r->u8();
    out.cpus = *r->u8();
    const std::uint8_t rsvd0 = *r->u8();
    out.memory_mib = *r->le32();
    const std::uint32_t rsvd1 = *r->le32();
    const auto network = *r->bytes(service_vm_network_size);
    std::ranges::copy(network, out.network.begin());
    // Printable, then zero padding only, and not empty.
    const auto end = std::ranges::find(network, std::byte{0});
    const bool text =
        end != network.begin() &&
        std::all_of(network.begin(), end,
                    [](std::byte b) { return b >= std::byte{0x20} && b <= std::byte{0x7E}; }) &&
        std::all_of(end, network.end(), [](std::byte b) { return b == std::byte{0}; });
    if (!proto::known(static_cast<proto::ServiceKind>(out.service)) ||
        state < std::to_underlying(ServiceVmRunState::running) ||
        state > std::to_underlying(ServiceVmRunState::sanitizing) ||
        !proto::split_byte_valid(out.split) || out.cpus == 0 || out.memory_mib == 0 || rsvd0 != 0 ||
        rsvd1 != 0 || !text) {
        return invalid();
    }
    out.state = static_cast<ServiceVmRunState>(state);
    return out;
}

// Widens expected<T> to expected<Body>.
template<typename T>
auto to_body(std::expected<T, BodyError> r) noexcept -> std::expected<Body, BodyError> {
    if (!r) {
        return std::unexpected(r.error());
    }
    return Body{std::move(*r)};
}

template<typename... F> struct Overloaded : F... {
    using F::operator()...;
};

}  // namespace

auto is_command(Type t) noexcept -> bool {
    return std::to_underlying(t) < std::to_underlying(Type::response);
}

auto is_helm_command(Type t) noexcept -> bool {
    return t == Type::standing_chunk || t == Type::standing_start || t == Type::cell_key_chunk ||
           t == Type::host_power || t == Type::helm_group || t == Type::helm_disk_boot ||
           t == Type::vm_census || t == Type::iscsi_boot || t == Type::helm_handover;
}

auto to_string(DecodeError e) noexcept -> const char* {
    switch (e) {
        case DecodeError::bad_magic:
            return "bad_magic";
        case DecodeError::bad_version:
            return "bad_version";
        case DecodeError::unknown_type:
            return "unknown_type";
        case DecodeError::body_too_long:
            return "body_too_long";
        case DecodeError::reserved_not_zero:
            return "reserved_not_zero";
        case DecodeError::bad_key_id:
            return "bad_key_id";
        case DecodeError::bad_server_id:
            return "bad_server_id";
    }
    return "unknown";
}

auto to_string(BodyError e) noexcept -> const char* {
    switch (e) {
        case BodyError::wrong_type:
            return "wrong_type";
        case BodyError::wrong_length:
            return "wrong_length";
        case BodyError::invalid_field:
            return "invalid_field";
        case BodyError::reserved_type:
            return "reserved_type";
    }
    return "unknown";
}

auto decode(const Slot& slot) noexcept -> std::expected<Message, DecodeError> {
    wire::Reader r{slot};
    // The slot is a fixed 256 bytes, so none of these header reads can fail.
    Message msg;
    msg.header.magic = *r.le32();
    msg.header.version = *r.le16();
    const std::uint16_t raw_type = *r.le16();
    msg.header.seq = *r.le64();
    msg.header.body_len = *r.le16();
    msg.header.key_id = *r.le16();
    const auto reserved = *r.bytes(header_reserved_size);
    msg.header.server_id = *r.le64();

    if (msg.header.magic != magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (msg.header.version != protocol_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!known_type(raw_type)) {
        return std::unexpected(DecodeError::unknown_type);
    }
    msg.header.type = static_cast<Type>(raw_type);
    if (msg.header.body_len > max_body) {
        return std::unexpected(DecodeError::body_too_long);
    }
    if (!all_zero(reserved)) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (!key_id_fits(msg.header.type, msg.header.key_id)) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (!server_id_fits(msg.header.type, msg.header.server_id)) {
        return std::unexpected(DecodeError::bad_server_id);
    }

    const auto body_region = std::span{slot}.subspan(header_size, max_body);
    // Bytes past body_len must be zero: no hidden data in the signed region.
    if (!all_zero(body_region.subspan(msg.header.body_len))) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    const auto signature = std::span{slot}.subspan(signature_offset, signature_size);
    // helm's own commands are unsigned: no bytes hide where a signature goes.
    if (is_helm_command(msg.header.type) && !all_zero(signature)) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    std::ranges::copy(body_region, msg.body.begin());
    std::ranges::copy(signature, msg.signature.begin());
    return msg;
}

auto encode(const Header& header, std::span<const std::byte> body,
            std::span<const std::byte, signature_size> signature)
    -> std::expected<Slot, DecodeError> {
    if (body.size() > max_body || header.body_len != body.size()) {
        return std::unexpected(DecodeError::body_too_long);
    }
    if (!known_type(std::to_underlying(header.type))) {
        return std::unexpected(DecodeError::unknown_type);
    }
    if (!key_id_fits(header.type, header.key_id)) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (!server_id_fits(header.type, header.server_id)) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (is_helm_command(header.type) && !all_zero(signature)) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    Slot slot{};
    wire::SpanWriter w{slot};
    // Fixed-size slot: these writes cannot overflow.
    (void)w.write(header.magic, wire::Order::little);
    (void)w.write(header.version, wire::Order::little);
    (void)w.write(std::to_underlying(header.type), wire::Order::little);
    (void)w.write(header.seq, wire::Order::little);
    (void)w.write(header.body_len, wire::Order::little);
    (void)w.write(header.key_id, wire::Order::little);
    (void)w.write(std::uint32_t{0}, wire::Order::little);  // reserved
    (void)w.write(header.server_id, wire::Order::little);
    std::ranges::copy(body, slot.begin() + header_size);
    std::ranges::copy(signature, slot.begin() + signature_offset);
    return slot;
}

auto decode_create_vm(const Message& msg) noexcept -> std::expected<CreateVm, BodyError> {
    if (msg.header.type != Type::create_vm) {
        return std::unexpected(BodyError::wrong_type);
    }
    if (msg.header.body_len < create_vm_body_len ||
        (msg.header.body_len - create_vm_body_len) % device_ref_len != 0) {
        return std::unexpected(BodyError::wrong_length);
    }
    // body: vm_id u64 | vcpus u16 | memory_mib u32 | boot_mode u8 |
    // drive_count u8 | drives [drive_count] x device
    wire::Reader r{msg.body_bytes()};
    CreateVm out;
    out.vm_id = *r.le64();
    out.vcpus = *r.le16();
    out.memory_mib = *r.le32();
    const std::uint8_t boot = *r.u8();
    const std::uint8_t drives = *r.u8();
    if (msg.header.body_len != create_vm_body_len + device_ref_len * std::size_t{drives}) {
        return std::unexpected(BodyError::wrong_length);
    }
    if (out.vm_id == 0 || out.vcpus == 0 || out.vcpus > max_vcpus || out.memory_mib == 0 ||
        boot != std::to_underlying(BootMode::volume) || drives > max_vm_direct_drives) {
        return std::unexpected(BodyError::invalid_field);
    }
    out.boot_mode = BootMode::volume;
    out.drives.reserve(drives);
    for (std::uint8_t i = 0; i < drives; ++i) {
        const auto dev = read_device(r);
        if (!dev || dev->type != DeviceType::nvme_drive ||
            std::ranges::find(out.drives, *dev) != out.drives.end()) {
            return std::unexpected(BodyError::invalid_field);
        }
        out.drives.push_back(*dev);
    }
    return out;
}

auto decode_destroy_vm(const Message& msg) noexcept -> std::expected<DestroyVm, BodyError> {
    if (msg.header.type != Type::destroy_vm) {
        return std::unexpected(BodyError::wrong_type);
    }
    if (msg.header.body_len != destroy_vm_body_len) {
        return std::unexpected(BodyError::wrong_length);
    }
    // body: vm_id u64 | flags u8 (bit 0 = persist volumes; others must be 0)
    wire::Reader r{msg.body_bytes()};
    DestroyVm out;
    out.vm_id = *r.le64();
    const std::uint8_t flags = *r.u8();
    if (out.vm_id == 0 || (flags & static_cast<std::uint8_t>(~destroy_flags_known)) != 0) {
        return std::unexpected(BodyError::invalid_field);
    }
    out.persist_volumes = (flags & destroy_flag_persist_volumes) != 0;
    return out;
}

auto decode_body(const Message& msg) noexcept -> std::expected<Body, BodyError> {
    switch (msg.header.type) {
        case Type::create_vm:
            return to_body(decode_create_vm(msg));
        case Type::destroy_vm:
            return to_body(decode_destroy_vm(msg));
        case Type::list_vms:
            return to_body(decode_list_vms(msg));
        case Type::vm_status:
            return to_body(decode_vm_status(msg));
        case Type::attach_device:
            return to_body(decode_attach_device(msg));
        case Type::detach_device:
            return to_body(decode_detach_device(msg));
        case Type::create_volume:
            return to_body(decode_create_volume(msg));
        case Type::delete_volume:
            return to_body(decode_delete_volume(msg));
        case Type::attach_volume:
            return to_body(decode_attach_volume(msg));
        case Type::detach_volume:
            return to_body(decode_detach_volume(msg));
        case Type::rewrap_volume:
            return to_body(decode_rewrap_volume(msg));
        case Type::withdraw_detach:
            return to_body(decode_withdraw_detach(msg));
        case Type::convert_volume:
            return to_body(decode_convert_volume(msg));
        case Type::create_network:
            return to_body(decode_network<CreateNetwork>(msg, Type::create_network));
        case Type::delete_network:
            return to_body(decode_network<DeleteNetwork>(msg, Type::delete_network));
        case Type::gpu_vf_config:
            return std::unexpected(BodyError::reserved_type);
        case Type::standing_chunk:
            return to_body(decode_standing_chunk(msg));
        case Type::standing_start:
            return to_body(decode_standing_start(msg));
        case Type::cell_key_chunk:
            return to_body(decode_cell_key_chunk(msg));
        case Type::host_power:
            return to_body(decode_relay<HostPowerRelay>(
                msg, Type::host_power, [](std::span<const std::byte> f) {
                    return proto::decode_host_power(f).has_value();
                }));
        case Type::helm_group:
            return to_body(decode_relay<HelmGroupRelay>(
                msg, Type::helm_group, [](std::span<const std::byte> f) {
                    return proto::decode_helm_group(f).has_value();
                }));
        case Type::helm_disk_boot:
            return to_body(decode_helm_disk_boot(msg));
        case Type::vm_census:
            return to_body(decode_vm_census(msg));
        case Type::iscsi_boot:
            return to_body(decode_iscsi_boot(msg));
        case Type::service_vm:
            return to_body(decode_service_vm(msg));
        case Type::drive_sanitized:
            return to_body(decode_drive_sanitized(msg));
        case Type::service_vm_state:
            return to_body(decode_service_vm_state_event(msg));
        case Type::response:
            return to_body(decode_response(msg));
        case Type::vm_exited:
            return to_body(decode_vm_exited(msg));
        case Type::device_released:
            return to_body(decode_device_released(msg));
        case Type::host_fault:
            return to_body(decode_host_fault(msg));
        case Type::scrub_done:
            return to_body(decode_scrub_done(msg));
        case Type::boot_released:
            return to_body(decode_boot_released(msg));
        case Type::provisioned:
            return to_body(decode_provisioned(msg));
        case Type::direct_drive:
            return to_body(decode_direct_drive(msg));
        case Type::helm_group_status:
            return to_body(decode_helm_group_status_chunk(msg));
        case Type::handover_asked:
            return to_body(decode_handover_asked(msg));
        case Type::helm_handover:
            return to_body(decode_helm_handover(msg));
    }
    // decode() admits only known types, but a hand-built Message may not.
    return std::unexpected(BodyError::wrong_type);
}

auto type_of(const Body& body) noexcept -> Type {
    return std::visit(Overloaded{
                          [](const ListVms&) { return Type::list_vms; },
                          [](const VmStatus&) { return Type::vm_status; },
                          [](const CreateVm&) { return Type::create_vm; },
                          [](const DestroyVm&) { return Type::destroy_vm; },
                          [](const AttachDevice&) { return Type::attach_device; },
                          [](const DetachDevice&) { return Type::detach_device; },
                          [](const CreateVolume&) { return Type::create_volume; },
                          [](const DeleteVolume&) { return Type::delete_volume; },
                          [](const AttachVolume&) { return Type::attach_volume; },
                          [](const DetachVolume&) { return Type::detach_volume; },
                          [](const RewrapVolume&) { return Type::rewrap_volume; },
                          [](const WithdrawDetach&) { return Type::withdraw_detach; },
                          [](const ConvertVolume&) { return Type::convert_volume; },
                          [](const CreateNetwork&) { return Type::create_network; },
                          [](const DeleteNetwork&) { return Type::delete_network; },
                          [](const Response&) { return Type::response; },
                          [](const VmExited&) { return Type::vm_exited; },
                          [](const DeviceReleased&) { return Type::device_released; },
                          [](const HostFault&) { return Type::host_fault; },
                          [](const ScrubDone&) { return Type::scrub_done; },
                          [](const BootReleased&) { return Type::boot_released; },
                          [](const StandingChunk&) { return Type::standing_chunk; },
                          [](const StandingStart&) { return Type::standing_start; },
                          [](const CellKeyChunk&) { return Type::cell_key_chunk; },
                          [](const HostPowerRelay&) { return Type::host_power; },
                          [](const HelmGroupRelay&) { return Type::helm_group; },
                          [](const HelmDiskBoot&) { return Type::helm_disk_boot; },
                          [](const VmCensus&) { return Type::vm_census; },
                          [](const IScsiBoot&) { return Type::iscsi_boot; },
                          [](const ServiceVmCommand&) { return Type::service_vm; },
                          [](const DriveSanitized&) { return Type::drive_sanitized; },
                          [](const ServiceVmStateEvent&) { return Type::service_vm_state; },
                          [](const Provisioned&) { return Type::provisioned; },
                          [](const DirectDriveEvent&) { return Type::direct_drive; },
                          [](const HelmGroupStatusChunk&) { return Type::helm_group_status; },
                          [](const HandoverAsked&) { return Type::handover_asked; },
                          [](const HelmHandover&) { return Type::helm_handover; },
                      },
                      body);
}

auto encode_body(const Body& body) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    std::visit(Overloaded{
                   [](const ListVms&) {},
                   [&](const VmStatus& b) { w.le64(b.vm_id); },
                   [&](const CreateVm& b) {
                       w.le64(b.vm_id);
                       w.le16(b.vcpus);
                       w.le32(b.memory_mib);
                       w.u8(std::to_underlying(b.boot_mode));
                       w.u8(static_cast<std::uint8_t>(b.drives.size()));
                       for (const auto& d : b.drives) {
                           write_device(w, d);
                       }
                   },
                   [&](const DestroyVm& b) {
                       w.le64(b.vm_id);
                       w.u8(b.persist_volumes ? destroy_flag_persist_volumes : std::uint8_t{0});
                   },
                   [&](const AttachDevice& b) {
                       w.le64(b.vm_id);
                       write_device(w, b.device);
                       w.le32(b.vni);
                       w.le64(b.nic_id);
                       w.bytes(b.mac);
                       w.le16(0);
                   },
                   [&](const DetachDevice& b) {
                       w.le64(b.vm_id);
                       write_device(w, b.device);
                       w.le16(b.timeout_s);
                       w.u8(std::to_underlying(b.policy));
                       w.u8(reserved_byte);
                   },
                   [&](const CreateVolume& b) {
                       w.le64(b.volume_id);
                       w.le64(b.owner_vm);
                       w.le32(b.size_gib);
                       if (b.image_store != 0) {
                           w.le16(b.image_store);
                           w.le16(0);
                           w.bytes(b.image_name);
                       }
                   },
                   [&](const DeleteVolume& b) { w.le64(b.volume_id); },
                   [&](const AttachVolume& b) {
                       w.le64(b.volume_id);
                       w.le64(b.vm_id);
                       write_device(w, b.device);
                       if (b.interface != volume_interface_none) {
                           w.u8(b.interface);
                           w.u8(reserved_byte);
                           w.le16(0);
                       }
                   },
                   [&](const DetachVolume& b) {
                       w.le64(b.volume_id);
                       w.le64(b.vm_id);
                       write_device(w, b.device);
                       w.le16(b.timeout_s);
                       w.u8(std::to_underlying(b.policy));
                       w.u8(reserved_byte);
                   },
                   [&](const RewrapVolume& b) {
                       w.le64(b.volume_id);
                       w.le64(b.from_vm);
                       w.le64(b.to_vm);
                   },
                   [&](const WithdrawDetach& b) {
                       w.le64(b.volume_id);
                       w.le64(b.vm_id);
                       write_device(w, b.device);
                   },
                   [&](const ConvertVolume& b) {
                       w.le64(b.local_volume_id);
                       w.le64(b.owner_vm);
                       w.le64(b.network_volume_id);
                       w.u8(std::to_underlying(b.direction));
                       w.u8(reserved_byte);
                       w.le16(0);
                       w.le32(b.mib_per_s);
                   },
                   [&](const CreateNetwork& b) { w.le32(b.vni); },
                   [&](const DeleteNetwork& b) { w.le32(b.vni); },
                   [&](const Response& b) {
                       w.le64(b.in_reply_to);
                       w.le16(std::to_underlying(b.command));
                       w.le16(std::to_underlying(b.status));
                       w.bytes(std::span{b.payload}.first(
                           std::min<std::size_t>(b.payload_len, max_response_payload)));
                   },
                   [&](const VmExited& b) {
                       w.le64(b.vm_id);
                       w.le32(b.exit_status);
                       w.u8(std::to_underlying(b.reason));
                       w.u8(reserved_byte);
                   },
                   [&](const DeviceReleased& b) {
                       w.le64(b.vm_id);
                       write_device(w, b.device);
                       w.u8(std::to_underlying(b.reset));
                       w.u8(reserved_byte);
                   },
                   [&](const HostFault& b) {
                       w.le16(std::to_underlying(b.code));
                       w.u8(b.slot);
                       w.u8(reserved_byte);
                       w.le64(b.detail);
                   },
                   [&](const ScrubDone& b) {
                       write_device(w, b.device);
                       w.u8(std::to_underlying(b.result));
                       w.u8(reserved_byte);
                   },
                   [&](const BootReleased& b) { w.le64(b.boot_epoch); },
                   [&](const Provisioned& b) {
                       w.le64(b.boot_epoch);
                       w.bytes(b.sha256);
                   },
                   [&](const StandingChunk& b) {
                       w.le32(b.total);
                       w.le32(b.offset);
                       w.le16(b.len);
                       w.le16(0);
                       w.bytes(b.chunk_bytes());
                   },
                   [&](const HandoverAsked& b) {
                       w.u8(std::to_underlying(b.op));
                       w.bytes(std::array<std::byte, 7>{});
                       w.bytes(b.image);
                   },
                   [&](const HelmHandover& b) {
                       w.u8(helm_handover_ready);
                       w.bytes(std::array<std::byte, 7>{});
                       w.bytes(b.image);
                   },
                   [&](const HelmGroupStatusChunk& b) {
                       w.le32(b.total);
                       w.le32(b.offset);
                       w.le16(b.len);
                       w.le16(0);
                       w.bytes(b.chunk_bytes());
                   },
                   [&](const CellKeyChunk& b) {
                       w.le32(b.total);
                       w.le32(b.offset);
                       w.le16(b.len);
                       w.le16(0);
                       w.bytes(b.chunk_bytes());
                   },
                   [&](const StandingStart& b) {
                       w.le64(b.generation);
                       w.le16(b.index);
                       w.bytes(std::array<std::byte, 6>{});
                   },
                   [&](const HostPowerRelay& b) { w.bytes(b.frame); },
                   [&](const HelmGroupRelay& b) { w.bytes(b.frame); },
                   [&](const HelmDiskBoot& b) {
                       w.u8(std::to_underlying(b.op));
                       w.u8(b.slot);
                       for (int i = 0; i < 6; ++i) {
                           w.u8(0);
                       }
                   },
                   [&](const VmCensus& b) { w.le64(b.from_vm); },
                   [&](const IScsiBoot& b) {
                       w.le64(b.vm_id);
                       w.le64(b.volume_id);
                       for (const char c : b.secret) {
                           w.u8(static_cast<std::uint8_t>(c));
                       }
                       for (const char c : b.peer_secret) {
                           w.u8(static_cast<std::uint8_t>(c));
                       }
                   },
                   [&](const ServiceVmCommand& b) {
                       w.u8(std::to_underlying(b.op));
                       w.u8(b.service);
                       for (int i = 0; i < 6; ++i) {
                           w.u8(0);
                       }
                   },
                   [&](const DriveSanitized& b) {
                       w.u8(b.service);
                       w.u8(std::to_underlying(b.result));
                       w.u8(b.action);
                       w.u8(b.slot);
                       w.bytes(b.serial);
                   },
                   [&](const DirectDriveEvent& b) {
                       w.u8(b.slot);
                       w.u8(std::to_underlying(b.state));
                       w.le16(b.function);
                       w.le32(0);
                       w.le64(b.size_bytes);
                       w.bytes(b.serial);
                       w.bytes(b.firmware);
                       w.bytes(b.model);
                   },
                   [&](const ServiceVmStateEvent& b) {
                       w.u8(b.service);
                       w.u8(std::to_underlying(b.state));
                       w.le16(b.restarts);
                       w.u8(b.drives);
                       w.u8(b.split);
                       w.u8(b.cpus);
                       w.u8(0);
                       w.le32(b.memory_mib);
                       w.le32(0);
                       w.bytes(b.network);
                   },
               },
               body);
    return out;
}

auto encode_vm_status_payload(const VmStatusInfo& info) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le64(info.vm_id);
    w.u8(std::to_underlying(info.state));
    w.u8(info.devices);
    w.le16(info.vcpus);
    w.le32(info.hugepages);
    return out;
}

auto decode_vm_status_payload(std::span<const std::byte> payload) noexcept
    -> std::expected<VmStatusInfo, BodyError> {
    if (payload.size() != vm_status_payload_size) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{payload};
    VmStatusInfo out;
    out.vm_id = *r.le64();
    const std::uint8_t state = *r.u8();
    out.devices = *r.u8();
    out.vcpus = *r.le16();
    out.hugepages = *r.le32();
    if (out.vm_id == 0 || state < std::to_underlying(VmRunState::created) ||
        state > std::to_underlying(VmRunState::running) || out.vcpus == 0 || out.hugepages == 0) {
        return invalid();
    }
    out.state = static_cast<VmRunState>(state);
    return out;
}

auto encode_vm_list_payload(std::span<const std::uint64_t> vm_ids) -> std::vector<std::byte> {
    const std::size_t count = std::min(vm_ids.size(), max_listed_vms);
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le16(static_cast<std::uint16_t>(std::min<std::size_t>(vm_ids.size(), 0xFFFF)));
    w.le16(static_cast<std::uint16_t>(count));
    w.le32(0);
    for (std::size_t i = 0; i < count; ++i) {
        w.le64(vm_ids[i]);
    }
    return out;
}

auto decode_vm_list_payload(std::span<const std::byte> payload)
    -> std::expected<VmList, BodyError> {
    if (payload.size() < vm_list_fixed_size) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{payload};
    VmList out;
    out.total = *r.le16();
    const std::uint16_t count = *r.le16();
    const std::uint32_t rsvd = *r.le32();
    if (count > max_listed_vms ||
        payload.size() != vm_list_fixed_size + std::size_t{count} * sizeof(std::uint64_t)) {
        return std::unexpected(BodyError::wrong_length);
    }
    if (rsvd != 0 || count > out.total) {
        return invalid();
    }
    out.vm_ids.reserve(count);
    for (std::uint16_t i = 0; i < count; ++i) {
        const std::uint64_t id = *r.le64();
        if (id == 0 || (!out.vm_ids.empty() && id <= out.vm_ids.back())) {
            return invalid();
        }
        out.vm_ids.push_back(id);
    }
    if (count < out.total && count != max_listed_vms) {
        return invalid();  // a cut list is always a full one
    }
    return out;
}

auto census_page(std::span<const CensusVm> vms, std::uint64_t from_vm) -> VmCensusPage {
    VmCensusPage page;
    for (const auto& vm : vms) {
        if (vm.vm_id < from_vm) {
            continue;
        }
        if (page.vms.size() == max_census_vms) {
            page.more = true;
            break;
        }
        page.vms.push_back(vm);
    }
    return page;
}

auto encode_vm_census_page(const VmCensusPage& page) -> std::vector<std::byte> {
    const std::size_t count = std::min(page.vms.size(), max_census_vms);
    std::vector<std::byte> out;
    out.reserve(vm_census_fixed_size + (count * vm_census_entry_size));
    wire::Writer w{out};
    w.u8(static_cast<std::uint8_t>(count));
    w.u8(page.more || count < page.vms.size() ? 1 : 0);
    w.bytes(std::array<std::byte, 6>{});
    for (std::size_t i = 0; i < count; ++i) {
        w.le64(page.vms[i].vm_id);
        w.le16(page.vms[i].vcpus);
        w.le16(0);
        w.le32(page.vms[i].hugepages);
    }
    return out;
}

auto decode_vm_census_page(std::span<const std::byte> payload, std::uint64_t from_vm)
    -> std::expected<VmCensusPage, BodyError> {
    if (payload.size() < vm_census_fixed_size) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{payload};
    const std::uint8_t count = *r.u8();
    const std::uint8_t more = *r.u8();
    if (count > max_census_vms ||
        payload.size() != vm_census_fixed_size + (std::size_t{count} * vm_census_entry_size)) {
        return std::unexpected(BodyError::wrong_length);
    }
    for (int i = 0; i < 6; ++i) {
        if (*r.u8() != 0) {
            return invalid();
        }
    }
    // More to ask for needs a last ID to ask after.
    if (more > 1 || (more == 1 && count == 0)) {
        return invalid();
    }
    VmCensusPage page{.vms = {}, .more = more == 1};
    page.vms.reserve(count);
    for (std::uint8_t i = 0; i < count; ++i) {
        const std::uint64_t id = *r.le64();
        const std::uint16_t vcpus = *r.le16();
        const std::uint16_t rsvd = *r.le16();
        const std::uint32_t pages = *r.le32();
        if (rsvd != 0 || id == 0 || id < from_vm ||
            (!page.vms.empty() && id <= page.vms.back().vm_id)) {
            return invalid();
        }
        page.vms.push_back({.vm_id = id, .vcpus = vcpus, .hugepages = pages});
    }
    if (page.more && page.vms.back().vm_id == std::numeric_limits<std::uint64_t>::max()) {
        return invalid();
    }
    return page;
}

auto encode_helm_disk_boot_state(const HelmDiskBootState& s)
    -> std::array<std::byte, helm_disk_boot_state_len> {
    return {std::byte{s.running}, std::byte{s.primary}, std::byte{s.next}, std::byte{0}};
}

auto decode_helm_disk_boot_state(std::span<const std::byte> payload) noexcept
    -> std::expected<HelmDiskBootState, BodyError> {
    if (payload.size() != helm_disk_boot_state_len) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{payload};
    HelmDiskBootState out{.running = *r.u8(), .primary = *r.u8(), .next = *r.u8()};
    const auto slot = [](std::uint8_t v) { return v == 1 || v == 2; };
    if (*r.u8() != 0 || !slot(out.running) || !slot(out.primary) ||
        (out.next != helm_disk_no_next && !slot(out.next))) {
        return std::unexpected(BodyError::invalid_field);
    }
    return out;
}

auto encode_service_vm_state(const ServiceVmState& s)
    -> std::array<std::byte, service_vm_state_len> {
    std::array<std::byte, service_vm_state_len> out{};
    out[0] = std::byte{s.service};
    out[1] = std::byte{std::to_underlying(s.state)};
    out[2] = std::byte{static_cast<std::uint8_t>(s.restarts & 0xFFU)};
    out[3] = std::byte{static_cast<std::uint8_t>(s.restarts >> 8U)};
    out[4] = std::byte{s.drives};
    return out;
}

auto decode_service_vm_state(std::span<const std::byte> payload) noexcept
    -> std::expected<ServiceVmState, BodyError> {
    if (payload.size() != service_vm_state_len) {
        return std::unexpected(BodyError::wrong_length);
    }
    wire::Reader r{payload};
    ServiceVmState out;
    out.service = *r.u8();
    const std::uint8_t state = *r.u8();
    out.restarts = *r.le16();
    out.drives = *r.u8();
    const bool zero = *r.u8() == 0 && *r.u8() == 0 && *r.u8() == 0;
    if (!zero || !proto::known(static_cast<proto::ServiceKind>(out.service)) ||
        state < std::to_underlying(ServiceVmRunState::running) ||
        state > std::to_underlying(ServiceVmRunState::sanitizing)) {
        return std::unexpected(BodyError::invalid_field);
    }
    out.state = static_cast<ServiceVmRunState>(state);
    return out;
}

auto drive_serial_field(std::string_view serial) -> std::array<std::byte, drive_serial_size> {
    std::array<std::byte, drive_serial_size> out{};
    out.fill(std::byte{' '});
    for (std::size_t i = 0; i < std::min(serial.size(), drive_serial_size); ++i) {
        const auto c = static_cast<unsigned char>(serial[i]);
        out.at(i) = std::byte{c >= 0x20 && c <= 0x7E ? c : static_cast<unsigned char>('?')};
    }
    return out;
}

auto service_vm_network_field(std::string_view bdf)
    -> std::array<std::byte, service_vm_network_size> {
    std::array<std::byte, service_vm_network_size> out{};
    for (std::size_t i = 0; i < std::min(bdf.size(), service_vm_network_size); ++i) {
        const auto c = static_cast<unsigned char>(bdf[i]);
        out.at(i) = std::byte{c >= 0x20 && c <= 0x7E ? c : static_cast<unsigned char>('?')};
    }
    return out;
}

auto helm_group_status_chunks(std::span<const std::byte> body)
    -> std::vector<HelmGroupStatusChunk> {
    std::vector<HelmGroupStatusChunk> out;
    if (body.empty() || body.size() > max_helm_group_status_transfer) {
        return out;
    }
    const auto total = static_cast<std::uint32_t>(body.size());
    for (std::size_t at = 0; at < body.size(); at += max_standing_chunk) {
        const auto piece = body.subspan(at, std::min(max_standing_chunk, body.size() - at));
        HelmGroupStatusChunk c{.total = total,
                               .offset = static_cast<std::uint32_t>(at),
                               .len = static_cast<std::uint16_t>(piece.size()),
                               .bytes = {}};
        std::ranges::copy(piece, c.bytes.begin());
        out.push_back(c);
    }
    return out;
}

}  // namespace ak::helm::mailbox
