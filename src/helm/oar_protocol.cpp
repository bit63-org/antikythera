// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/oar_protocol.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <tuple>
#include <utility>

#include "common/wire.hpp"

namespace ak::helm::oar {

namespace {

constexpr std::uint8_t zero8 = 0;
constexpr std::uint16_t zero16 = 0;
constexpr std::uint32_t zero32 = 0;
constexpr std::byte mac_multicast_bit{0x01};
constexpr std::byte mac_local_bit{0x02};
constexpr std::uint32_t logical_block_4k = 4096;

// Fixed-size bodies: reject both short and long input before reading.
auto check_size(std::span<const std::byte> body, std::size_t want) noexcept
    -> std::expected<void, BodyError> {
    if (body.size() < want) {
        return std::unexpected(BodyError::truncated);
    }
    if (body.size() > want) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    return {};
}

// A role serves no direct drive: those are hull's (storage-vm-nvme
// Requirement 20), so the oar wire does not carry the type.
auto known_function_type(std::uint8_t v) noexcept -> bool {
    return v != std::to_underlying(FunctionType::nvme_drive) &&
           std::ranges::any_of(all_function_types,
                               [v](FunctionType t) { return std::to_underlying(t) == v; });
}

auto known_cleaning_action(std::uint8_t v) noexcept -> bool {
    return v <= std::to_underlying(CleaningAction::scrub_gpu_vf);
}

auto known_status(std::uint8_t v) noexcept -> bool {
    return v <= std::to_underlying(Status::unsupported);
}

auto known_role(std::uint8_t v) noexcept -> bool {
    return v >= std::to_underlying(Role::net) && v <= std::to_underlying(Role::edge);
}

auto known_health(std::uint8_t v) noexcept -> bool {
    return v <= std::to_underlying(HealthState::faulted);
}

auto valid_mac(const Mac& mac) noexcept -> bool {
    return (mac[0] & mac_local_bit) != std::byte{0} && (mac[0] & mac_multicast_bit) == std::byte{0};
}

auto all_zero(std::span<const std::byte> bytes) noexcept -> bool {
    return std::ranges::all_of(bytes, [](std::byte b) { return b == std::byte{0}; });
}

// The config a function type takes: which variant alternative it must hold.
auto config_matches(FunctionType type, const FunctionConfig& config) noexcept -> bool {
    switch (type) {
        case FunctionType::nic_vf:
            return std::holds_alternative<NicConfig>(config);
        case FunctionType::blk_fn:
            return std::holds_alternative<BlkConfig>(config);
        case FunctionType::gpu_whole:
        case FunctionType::gpu_vf:
            return std::holds_alternative<std::monostate>(config);
        case FunctionType::nvme_drive:
            return false;
    }
    return false;
}

auto check_nic(const NicConfig& n) noexcept -> std::expected<void, BodyError> {
    if (n.nic_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (n.vni == 0 || n.vni > max_vni) {
        return std::unexpected(BodyError::bad_vni);
    }
    if (!valid_mac(n.mac)) {
        return std::unexpected(BodyError::bad_mac);
    }
    return {};
}

auto check_prepare(const PrepareFunction& p) noexcept -> std::expected<void, BodyError> {
    if (!known_function_type(std::to_underlying(p.type))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (p.vm_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (!config_matches(p.type, p.config)) {
        return std::unexpected(BodyError::type_mismatch);
    }
    if (const auto* nic = std::get_if<NicConfig>(&p.config)) {
        return check_nic(*nic);
    }
    if (const auto* blk = std::get_if<BlkConfig>(&p.config); blk != nullptr) {
        if (blk->volume_id == 0 || (blk->attachment_id == 0) != (blk->generation == 0)) {
            return std::unexpected(BodyError::zero_id);
        }
        if (blk->interface && !proto::detail::known(*blk->interface)) {
            return std::unexpected(BodyError::unknown_enum);
        }
    }
    return {};
}

auto config_size(FunctionType type) noexcept -> std::size_t {
    switch (type) {
        case FunctionType::nic_vf:
            return nic_config_size;
        case FunctionType::blk_fn:
            return blk_config_size;
        case FunctionType::gpu_whole:
        case FunctionType::gpu_vf:
        case FunctionType::nvme_drive:
            return 0;
    }
    return 0;
}

auto check_chunk(std::uint32_t total, std::uint32_t offset, std::size_t len) noexcept
    -> std::expected<void, BodyError> {
    if (total == 0 || total > max_map_frame || len == 0 || len > max_map_chunk || offset >= total ||
        len > total - offset) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return {};
}

auto check_inventory(const Inventory& inv) noexcept -> std::expected<void, BodyError> {
    if (!known_role(std::to_underlying(inv.role))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (inv.functions.size() > max_inventory_entries) {
        return std::unexpected(BodyError::too_many_entries);
    }
    // The network role and an edge role run a VTEP; no other role has one.
    if (all_zero(inv.vtep) == (inv.role == Role::net || inv.role == Role::edge)) {
        return std::unexpected(BodyError::bad_vtep);
    }
    for (std::size_t i = 0; i < inv.functions.size(); ++i) {
        const auto& e = inv.functions[i];
        if (!known_function_type(std::to_underlying(e.type))) {
            return std::unexpected(BodyError::unknown_enum);
        }
        if (!role_serves(inv.role, e.type)) {
            return std::unexpected(BodyError::type_mismatch);
        }
        if (i > 0 && e.fn <= inv.functions[i - 1].fn) {
            return std::unexpected(BodyError::not_increasing);
        }
    }
    return {};
}

// Body for a function and volume (deliver_key and drop_key share it).
auto write_fn_volume(wire::Writer& w, FunctionNumber fn, VolumeId volume) -> void {
    w.le16(fn);
    w.le16(zero16);
    w.le32(zero32);
    w.le64(volume);
}

struct FnVolume {
    FunctionNumber fn;
    VolumeId volume;
};

auto read_fn_volume(wire::Reader& r) noexcept -> std::expected<FnVolume, BodyError> {
    const auto fn = r.le16();
    const auto reserved16 = r.le16();
    const auto reserved32 = r.le32();
    const auto volume = r.le64();
    if (!fn || !reserved16 || !reserved32 || !volume) {
        return std::unexpected(BodyError::truncated);
    }
    if (*reserved16 != 0 || *reserved32 != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (*volume == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    return FnVolume{.fn = *fn, .volume = *volume};
}

auto check_wrapped_key(std::span<const std::byte> key) noexcept -> std::expected<void, BodyError> {
    if (key.empty() || key.size() > max_wrapped_volume_key) {
        return std::unexpected(BodyError::bad_key_length);
    }
    return {};
}

auto check_create_volume(const CreateVolume& c) noexcept -> std::expected<void, BodyError> {
    if (c.volume_id == 0 || c.owner_vm == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if ((c.block_size != sector_size && c.block_size != logical_block_4k) ||
        c.capacity_sectors == 0 || c.capacity_sectors > max_capacity_sectors ||
        c.capacity_sectors % (c.block_size / sector_size) != 0) {
        return std::unexpected(BodyError::bad_geometry);
    }
    const bool zero_name =
        std::ranges::all_of(c.image_name, [](std::byte b) { return b == std::byte{0}; });
    if (c.image_store == 0) {
        if (!zero_name) {
            return std::unexpected(BodyError::bad_image);
        }
        return check_wrapped_key(c.wrapped_key);
    }
    if (zero_name) {
        return std::unexpected(BodyError::bad_image);
    }
    // An image volume may have no key (a plain image).
    if (c.wrapped_key.size() > max_wrapped_volume_key) {
        return std::unexpected(BodyError::bad_key_length);
    }
    return {};
}

auto check_rewrap_volume(const RewrapVolume& r) noexcept -> std::expected<void, BodyError> {
    if (r.volume_id == 0 || r.owner_vm == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    return check_wrapped_key(r.wrapped_key);
}

// The wrapped key that ends a volume body: exactly `len` bytes must remain.
auto read_wrapped_key(wire::Reader& r, std::uint16_t len) noexcept
    -> std::expected<std::span<const std::byte>, BodyError> {
    if (len == 0 || len > max_wrapped_volume_key || r.remaining() != len) {
        return std::unexpected(BodyError::bad_key_length);
    }
    return r.rest();
}

}  // namespace

auto role_serves(Role role, FunctionType type) noexcept -> bool {
    switch (role) {
        case Role::net:
            return type == FunctionType::nic_vf;
        case Role::blk:
            return type == FunctionType::blk_fn;
        case Role::gpu:
            return is_gpu(type);
        case Role::hold:
        case Role::khold:
        case Role::edge:
            return false;
    }
    return false;
}

// ---- prepare_function -----------------------------------------------------

auto encode_prepare_function(const PrepareFunction& p)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_prepare(p); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(prepare_head_size + config_size(p.type));
    wire::Writer w{out};
    w.le16(p.fn);
    w.u8(std::to_underlying(p.type));
    w.u8(zero8);
    w.le32(zero32);
    w.le64(p.vm_id);
    if (const auto* nic = std::get_if<NicConfig>(&p.config)) {
        w.le64(nic->nic_id);
        w.le32(nic->vni);
        w.bytes(nic->mac);
        w.le16(zero16);
    } else if (const auto* blk = std::get_if<BlkConfig>(&p.config)) {
        w.le64(blk->volume_id);
        w.le64(blk->attachment_id);
        w.le32(blk->generation);
        w.u8(blk->interface ? std::to_underlying(*blk->interface) : zero8);
        w.u8(zero8);
        w.le16(zero16);
    }
    return out;
}

auto decode_prepare_function(std::span<const std::byte> body) noexcept
    -> std::expected<PrepareFunction, BodyError> {
    if (body.size() < prepare_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    PrepareFunction p;
    p.fn = r.le16().value_or(0);
    const auto type = r.u8().value_or(0);
    const auto reserved8 = r.u8().value_or(0);
    const auto reserved32 = r.le32().value_or(0);
    p.vm_id = r.le64().value_or(0);
    if (reserved8 != 0 || reserved32 != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!known_function_type(type)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    p.type = static_cast<FunctionType>(type);
    if (auto ok = check_size(r.rest(), config_size(p.type)); !ok) {
        return std::unexpected(ok.error());
    }
    if (p.type == FunctionType::nic_vf) {
        NicConfig nic;
        nic.nic_id = r.le64().value_or(0);
        nic.vni = r.le32().value_or(0);
        std::ranges::copy(r.bytes(mac_size).value_or(std::span<const std::byte>{}),
                          nic.mac.begin());
        if (r.le16().value_or(0) != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        p.config = nic;
    } else if (p.type == FunctionType::blk_fn) {
        BlkConfig blk;
        blk.volume_id = r.le64().value_or(0);
        blk.attachment_id = r.le64().value_or(0);
        blk.generation = r.le32().value_or(0);
        // 0 names none, as a helm from before the field: virtio-blk.
        if (const auto interface = r.u8().value_or(0); interface != 0) {
            blk.interface = static_cast<proto::GuestBlockInterface>(interface);
        }
        if (r.u8().value_or(0) != 0 || r.le16().value_or(0) != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        p.config = blk;
    }
    if (auto ok = check_prepare(p); !ok) {
        return std::unexpected(ok.error());
    }
    return p;
}

// ---- clean_function -------------------------------------------------------

auto encode_clean_function(const CleanFunction& c)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (!known_cleaning_action(std::to_underlying(c.action))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    std::vector<std::byte> out;
    out.reserve(clean_function_size);
    wire::Writer w{out};
    w.le16(c.fn);
    w.u8(std::to_underlying(c.action));
    w.u8(zero8);
    return out;
}

auto decode_clean_function(std::span<const std::byte> body) noexcept
    -> std::expected<CleanFunction, BodyError> {
    if (auto ok = check_size(body, clean_function_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto fn = r.le16().value_or(0);
    const auto action = r.u8().value_or(0);
    if (r.u8().value_or(0) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!known_cleaning_action(action)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    return CleanFunction{.fn = fn, .action = static_cast<CleaningAction>(action)};
}

// ---- deliver_key / drop_key -----------------------------------------------

auto encode_deliver_key(const DeliverKey& d) -> std::expected<std::vector<std::byte>, BodyError> {
    if (d.volume_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    // Reserved to the exact size so the buffer never reallocates and leaves
    // a stray copy of the key behind.
    std::vector<std::byte> out;
    out.reserve(d.image_key ? deliver_keys_size : deliver_key_size);
    wire::Writer w{out};
    write_fn_volume(w, d.fn, d.volume_id);
    w.bytes(d.key);
    if (d.image_key) {
        w.bytes(*d.image_key);
    }
    return out;
}

auto decode_deliver_key(std::span<const std::byte> body) noexcept
    -> std::expected<DeliverKey, BodyError> {
    // One key, or the ephemeral key and an image key.
    if (body.size() != deliver_keys_size) {
        if (auto ok = check_size(body, deliver_key_size); !ok) {
            return std::unexpected(ok.error());
        }
    }
    wire::Reader r{body};
    auto head = read_fn_volume(r);
    if (!head) {
        return std::unexpected(head.error());
    }
    const auto keys = r.rest();
    DeliverKey d{.fn = head->fn,
                 .volume_id = head->volume,
                 .key = keys.first<volume_key_size>(),
                 .image_key = std::nullopt};
    if (keys.size() == 2 * volume_key_size) {
        d.image_key = keys.subspan<volume_key_size, volume_key_size>();
    }
    return d;
}

auto encode_drop_key(const DropKey& d) -> std::expected<std::vector<std::byte>, BodyError> {
    if (d.volume_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    std::vector<std::byte> out;
    out.reserve(drop_key_size);
    wire::Writer w{out};
    write_fn_volume(w, d.fn, d.volume_id);
    return out;
}

auto decode_drop_key(std::span<const std::byte> body) noexcept
    -> std::expected<DropKey, BodyError> {
    if (auto ok = check_size(body, drop_key_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    auto head = read_fn_volume(r);
    if (!head) {
        return std::unexpected(head.error());
    }
    return DropKey{.fn = head->fn, .volume_id = head->volume};
}

// ---- set_tunnel_key / set_tunnel_peer / remove_tunnel_peer ----------------

auto encode_set_tunnel_key(const SetTunnelKey& k)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (all_zero(k.private_key)) {
        return std::unexpected(BodyError::zero_key);
    }
    std::vector<std::byte> out;
    // No reallocation, no stray copy of the key.
    out.reserve(k.grace_seconds != 0 ? rotate_tunnel_key_size : set_tunnel_key_size);
    wire::Writer w{out};
    w.bytes(k.private_key);
    if (k.grace_seconds != 0) {
        w.le32(k.grace_seconds);
        w.le32(0);
    }
    return out;
}

auto decode_set_tunnel_key(std::span<const std::byte> body) noexcept
    -> std::expected<SetTunnelKey, BodyError> {
    if (body.size() != rotate_tunnel_key_size) {
        if (auto ok = check_size(body, set_tunnel_key_size); !ok) {
            return std::unexpected(ok.error());
        }
    }
    const auto key = body.first<tunnel_key_size>();
    if (all_zero(key)) {
        return std::unexpected(BodyError::zero_key);
    }
    SetTunnelKey out{.private_key = key};
    if (body.size() == rotate_tunnel_key_size) {
        wire::Reader r{body.subspan(tunnel_key_size)};
        const auto grace = r.le32();
        const auto reserved = r.le32();
        if (!grace || !reserved) {
            return std::unexpected(BodyError::truncated);
        }
        if (*reserved != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        if (*grace == 0) {
            return std::unexpected(BodyError::unknown_enum);  // a rotation has a grace
        }
        out.grace_seconds = *grace;
    }
    return out;
}

auto encode_set_tunnel_peer(const SetTunnelPeer& p)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (all_zero(p.vtep)) {
        return std::unexpected(BodyError::bad_vtep);
    }
    if (all_zero(p.public_key)) {
        return std::unexpected(BodyError::zero_key);
    }
    std::vector<std::byte> out;
    out.reserve(set_tunnel_peer_size);
    wire::Writer w{out};
    w.bytes(p.vtep);
    w.bytes(p.public_key);
    w.bytes(p.psk);
    return out;
}

auto decode_set_tunnel_peer(std::span<const std::byte> body) noexcept
    -> std::expected<SetTunnelPeer, BodyError> {
    if (auto ok = check_size(body, set_tunnel_peer_size); !ok) {
        return std::unexpected(ok.error());
    }
    SetTunnelPeer p{.vtep = {},
                    .public_key = body.subspan(vtep_size).first<tunnel_key_size>(),
                    .psk = body.subspan(vtep_size + tunnel_key_size).first<tunnel_key_size>()};
    std::ranges::copy(body.first<vtep_size>(), p.vtep.begin());
    if (all_zero(p.vtep)) {
        return std::unexpected(BodyError::bad_vtep);
    }
    if (all_zero(p.public_key)) {
        return std::unexpected(BodyError::zero_key);
    }
    return p;
}

auto encode_remove_tunnel_peer(const RemoveTunnelPeer& r)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (all_zero(r.vtep)) {
        return std::unexpected(BodyError::bad_vtep);
    }
    return std::vector<std::byte>(r.vtep.begin(), r.vtep.end());
}

auto decode_remove_tunnel_peer(std::span<const std::byte> body) noexcept
    -> std::expected<RemoveTunnelPeer, BodyError> {
    if (auto ok = check_size(body, remove_tunnel_peer_size); !ok) {
        return std::unexpected(ok.error());
    }
    RemoveTunnelPeer r;
    std::ranges::copy(body, r.vtep.begin());
    if (all_zero(r.vtep)) {
        return std::unexpected(BodyError::bad_vtep);
    }
    return r;
}

// ---- create_volume / delete_volume / rewrap_volume -------------------------

auto encode_create_volume(const CreateVolume& c)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_create_volume(c); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(create_volume_head_size + image_name_size + c.wrapped_key.size());
    wire::Writer w{out};
    w.le64(c.volume_id);
    w.le64(c.owner_vm);
    w.le64(c.capacity_sectors);
    w.le32(c.block_size);
    w.le16(static_cast<std::uint16_t>(c.wrapped_key.size()));
    w.le16(c.image_store);
    if (c.image_store != 0) {
        w.bytes(c.image_name);
    }
    w.bytes(c.wrapped_key);
    return out;
}

auto decode_create_volume(std::span<const std::byte> body) noexcept
    -> std::expected<CreateVolume, BodyError> {
    if (body.size() < create_volume_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    CreateVolume c;
    c.volume_id = r.le64().value_or(0);
    c.owner_vm = r.le64().value_or(0);
    c.capacity_sectors = r.le64().value_or(0);
    c.block_size = r.le32().value_or(0);
    const auto key_len = r.le16().value_or(0);
    c.image_store = r.le16().value_or(0);
    if (c.image_store != 0) {
        const auto name = r.bytes(image_name_size);
        if (!name) {
            return std::unexpected(BodyError::truncated);
        }
        std::ranges::copy(*name, c.image_name.begin());
        // A plain image's volume has no key: nothing may follow the name.
        if (key_len == 0) {
            if (r.remaining() != 0) {
                return std::unexpected(BodyError::bad_key_length);
            }
            if (auto ok = check_create_volume(c); !ok) {
                return std::unexpected(ok.error());
            }
            return c;
        }
    }
    auto key = read_wrapped_key(r, key_len);
    if (!key) {
        return std::unexpected(key.error());
    }
    c.wrapped_key = *key;
    if (auto ok = check_create_volume(c); !ok) {
        return std::unexpected(ok.error());
    }
    return c;
}

auto encode_delete_volume(const DeleteVolume& d)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (d.volume_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    std::vector<std::byte> out;
    out.reserve(delete_volume_size);
    wire::Writer w{out};
    w.le64(d.volume_id);
    return out;
}

auto decode_delete_volume(std::span<const std::byte> body) noexcept
    -> std::expected<DeleteVolume, BodyError> {
    if (auto ok = check_size(body, delete_volume_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto volume = r.le64().value_or(0);
    if (volume == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    return DeleteVolume{.volume_id = volume};
}

auto encode_rewrap_volume(const RewrapVolume& v)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_rewrap_volume(v); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(rewrap_volume_head_size + v.wrapped_key.size());
    wire::Writer w{out};
    w.le64(v.volume_id);
    w.le64(v.owner_vm);
    w.le16(static_cast<std::uint16_t>(v.wrapped_key.size()));
    w.le16(zero16);
    w.le32(zero32);
    w.bytes(v.wrapped_key);
    return out;
}

auto decode_rewrap_volume(std::span<const std::byte> body) noexcept
    -> std::expected<RewrapVolume, BodyError> {
    if (body.size() < rewrap_volume_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    RewrapVolume v;
    v.volume_id = r.le64().value_or(0);
    v.owner_vm = r.le64().value_or(0);
    const auto key_len = r.le16().value_or(0);
    const auto reserved16 = r.le16().value_or(0);
    const auto reserved32 = r.le32().value_or(0);
    if (reserved16 != 0 || reserved32 != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    auto key = read_wrapped_key(r, key_len);
    if (!key) {
        return std::unexpected(key.error());
    }
    v.wrapped_key = *key;
    if (auto ok = check_rewrap_volume(v); !ok) {
        return std::unexpected(ok.error());
    }
    return v;
}

// ---- map_update -----------------------------------------------------------

auto encode_map_chunk(const MapChunk& m) -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_chunk(m.total, m.offset, m.chunk.size()); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(map_chunk_head_size + m.chunk.size());
    wire::Writer w{out};
    w.le32(m.total);
    w.le32(m.offset);
    w.bytes(m.chunk);
    return out;
}

auto decode_map_chunk(std::span<const std::byte> body) noexcept
    -> std::expected<MapChunk, BodyError> {
    if (body.size() <= map_chunk_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    MapChunk m;
    m.total = r.le32().value_or(0);
    m.offset = r.le32().value_or(0);
    m.chunk = r.rest();
    if (auto ok = check_chunk(m.total, m.offset, m.chunk.size()); !ok) {
        return std::unexpected(ok.error());
    }
    return m;
}

auto decode_empty(std::span<const std::byte> body) noexcept -> std::expected<void, BodyError> {
    return check_size(body, 0);
}

// ---- Responses ------------------------------------------------------------

auto encode_response(Status status, std::span<const std::byte> body)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (!known_status(std::to_underlying(status))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (status != Status::ok && !body.empty()) {
        return std::unexpected(BodyError::status_with_body);
    }
    if (body.size() > max_body_size - response_head_size) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    std::vector<std::byte> out;
    out.reserve(response_head_size + body.size());
    wire::Writer w{out};
    w.u8(std::to_underlying(status));
    w.u8(zero8);
    w.bytes(body);
    return out;
}

auto decode_response(std::span<const std::byte> response) noexcept
    -> std::expected<ResponseView, BodyError> {
    if (response.size() < response_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{response};
    const auto status = r.u8().value_or(0);
    if (r.u8().value_or(0) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!known_status(status)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    const auto s = static_cast<Status>(status);
    if (s != Status::ok && r.remaining() != 0) {
        return std::unexpected(BodyError::status_with_body);
    }
    return ResponseView{.status = s, .body = r.rest()};
}

auto encode_inventory(const Inventory& inv) -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_inventory(inv); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(inventory_head_size + (inv.functions.size() * inventory_entry_size));
    wire::Writer w{out};
    w.u8(std::to_underlying(inv.role));
    w.u8(zero8);
    w.le16(static_cast<std::uint16_t>(inv.functions.size()));
    w.bytes(inv.vtep);
    for (const auto& e : inv.functions) {
        w.le16(e.fn);
        w.u8(std::to_underlying(e.type));
        w.u8(zero8);
    }
    return out;
}

auto decode_inventory(std::span<const std::byte> body) -> std::expected<Inventory, BodyError> {
    if (body.size() < inventory_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    const auto role = r.u8().value_or(0);
    const auto reserved = r.u8().value_or(0);
    const auto count = r.le16().value_or(0);
    Inventory inv;
    std::ranges::copy(r.bytes(vtep_size).value_or(std::span<const std::byte>{}), inv.vtep.begin());
    if (reserved != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!known_role(role)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    inv.role = static_cast<Role>(role);
    if (count > max_inventory_entries) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(r.rest(), std::size_t{count} * inventory_entry_size); !ok) {
        return std::unexpected(ok.error());
    }
    inv.functions.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto fn = r.le16().value_or(0);
        const auto type = r.u8().value_or(0);
        if (r.u8().value_or(0) != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        if (!known_function_type(type)) {
            return std::unexpected(BodyError::unknown_enum);
        }
        inv.functions.push_back({.fn = fn, .type = static_cast<FunctionType>(type)});
    }
    if (auto ok = check_inventory(inv); !ok) {
        return std::unexpected(ok.error());
    }
    return inv;
}

auto encode_replica_config_frame(std::span<const std::byte> frame)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = decode_replica_config_frame(frame); !ok) {
        return std::unexpected(ok.error());
    }
    return std::vector<std::byte>(frame.begin(), frame.end());
}

auto decode_replica_config_frame(std::span<const std::byte> body) noexcept
    -> std::expected<std::span<const std::byte>, BodyError> {
    if (body.size() < min_replica_config_frame) {
        return std::unexpected(BodyError::truncated);
    }
    if (body.size() > max_replica_config_frame) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    return body;
}

auto encode_volume_op_frame(std::span<const std::byte> frame)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_size(frame, volume_op_frame_size); !ok) {
        return std::unexpected(ok.error());
    }
    return std::vector<std::byte>(frame.begin(), frame.end());
}

auto decode_volume_op_frame(std::span<const std::byte> body) noexcept
    -> std::expected<std::span<const std::byte>, BodyError> {
    if (auto ok = check_size(body, volume_op_frame_size); !ok) {
        return std::unexpected(ok.error());
    }
    return body;
}

auto encode_lease_grant(const LeaseGrant& g) -> std::expected<std::vector<std::byte>, BodyError> {
    if (g.volume_id == 0 || g.epoch == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    std::vector<std::byte> out;
    out.reserve(lease_grant_size);
    wire::Writer w{out};
    w.le64(g.volume_id);
    w.le64(g.epoch);
    return out;
}

auto decode_lease_grant(std::span<const std::byte> body) noexcept
    -> std::expected<LeaseGrant, BodyError> {
    if (auto ok = check_size(body, lease_grant_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const LeaseGrant g{.volume_id = r.le64().value_or(0), .epoch = r.le64().value_or(0)};
    if (g.volume_id == 0 || g.epoch == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    return g;
}

auto encode_report_request(const ReportRequest& req)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (req.offset >= max_role_report) {
        return std::unexpected(BodyError::bad_chunk);
    }
    std::vector<std::byte> out;
    out.reserve(report_request_size);
    wire::Writer w{out};
    w.le64(req.ack);
    w.le32(req.offset);
    w.le32(zero32);
    return out;
}

auto decode_report_request(std::span<const std::byte> body) noexcept
    -> std::expected<ReportRequest, BodyError> {
    if (auto ok = check_size(body, report_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const ReportRequest req{.ack = r.le64().value_or(0), .offset = r.le32().value_or(0)};
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (req.offset >= max_role_report) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return req;
}

namespace {

auto check_report_chunk(const ReportChunk& c) noexcept -> std::expected<void, BodyError> {
    if (c.total == 0) {
        if (c.report_seq != 0 || c.offset != 0 || !c.chunk.empty()) {
            return std::unexpected(BodyError::bad_chunk);
        }
        return {};
    }
    if (c.report_seq == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (c.total > max_role_report || c.chunk.empty() || c.chunk.size() > max_report_chunk ||
        c.offset >= c.total || c.chunk.size() > c.total - c.offset) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return {};
}

}  // namespace

auto encode_report_chunk(const ReportChunk& c) -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_report_chunk(c); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(report_chunk_head_size + c.chunk.size());
    wire::Writer w{out};
    w.le64(c.report_seq);
    w.le32(c.total);
    w.le32(c.offset);
    w.bytes(c.chunk);
    return out;
}

auto decode_report_chunk(std::span<const std::byte> body) noexcept
    -> std::expected<ReportChunk, BodyError> {
    if (body.size() < report_chunk_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    ReportChunk c;
    c.report_seq = r.le64().value_or(0);
    c.total = r.le32().value_or(0);
    c.offset = r.le32().value_or(0);
    c.chunk = r.rest();
    if (auto ok = check_report_chunk(c); !ok) {
        return std::unexpected(ok.error());
    }
    return c;
}

namespace {

constexpr auto valid_eject_op(std::uint8_t raw) noexcept -> bool {
    return raw >= std::to_underlying(EjectOp::request) && raw <= std::to_underlying(EjectOp::query);
}

constexpr auto valid_eject_state(std::uint8_t raw) noexcept -> bool {
    return raw <= std::to_underlying(EjectState::released);
}

}  // namespace

auto encode_eject(const Eject& e) -> std::expected<std::vector<std::byte>, BodyError> {
    if (!valid_eject_op(std::to_underlying(e.op))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    std::vector<std::byte> out;
    out.reserve(eject_request_size);
    wire::Writer w{out};
    w.le16(e.fn);
    w.u8(std::to_underlying(e.op));
    w.u8(0);
    return out;
}

auto decode_eject(std::span<const std::byte> body) noexcept -> std::expected<Eject, BodyError> {
    if (auto ok = check_size(body, eject_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto fn = r.le16().value_or(0);
    const auto op = r.u8().value_or(0);
    if (r.u8().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!valid_eject_op(op)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    return Eject{.fn = fn, .op = static_cast<EjectOp>(op)};
}

auto encode_eject_answer(EjectState s) -> std::expected<std::vector<std::byte>, BodyError> {
    if (!valid_eject_state(std::to_underlying(s))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    std::vector<std::byte> out;
    out.reserve(eject_answer_size);
    wire::Writer w{out};
    w.u8(std::to_underlying(s));
    w.u8(0);
    return out;
}

auto decode_eject_answer(std::span<const std::byte> body) noexcept
    -> std::expected<EjectState, BodyError> {
    if (auto ok = check_size(body, eject_answer_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto state = r.u8().value_or(0xFF);
    if (r.u8().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!valid_eject_state(state)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    return static_cast<EjectState>(state);
}

// ---- copy_volume ---------------------------------------------------------------

namespace {

constexpr auto valid_copy_op(std::uint8_t raw) noexcept -> bool {
    return raw >= std::to_underlying(CopyOp::start) && raw <= std::to_underlying(CopyOp::release);
}

constexpr auto valid_copy_direction(std::uint8_t raw) noexcept -> bool {
    return raw == std::to_underlying(CopyDirection::to_network) ||
           raw == std::to_underlying(CopyDirection::to_local);
}

constexpr auto valid_copy_state(std::uint8_t raw) noexcept -> bool {
    return raw <= std::to_underlying(CopyVolumeState::failed);
}

constexpr auto valid_copy_failure(std::uint8_t raw) noexcept -> bool {
    return raw <= std::to_underlying(CopyVolumeFailure::crypto);
}

// The rules both ends hold a copy_volume request to.
auto check_copy_volume(const CopyVolume& c) noexcept -> std::expected<void, BodyError> {
    if (!valid_copy_op(std::to_underlying(c.op)) ||
        !valid_copy_direction(std::to_underlying(c.direction))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (c.local_volume_id == 0 || c.network_volume_id == 0 || c.attachment_id == 0 ||
        c.generation == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    const bool start = c.op == CopyOp::start;
    if (c.local_key.has_value() != start || c.network_key.has_value() != start) {
        return std::unexpected(BodyError::bad_key_length);
    }
    return {};
}

}  // namespace

auto encode_copy_volume(const CopyVolume& c) -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_copy_volume(c); !ok) {
        return std::unexpected(ok.error());
    }
    // Reserved to the exact size so the buffer never reallocates and leaves
    // a stray copy of a key behind.
    std::vector<std::byte> out;
    out.reserve(c.local_key ? copy_volume_start_size : copy_volume_head_size);
    wire::Writer w{out};
    w.u8(std::to_underlying(c.op));
    w.u8(std::to_underlying(c.direction));
    w.le16(zero16);
    w.le32(c.mib_per_s);
    w.le64(c.local_volume_id);
    w.le64(c.network_volume_id);
    w.le64(c.attachment_id);
    w.le32(c.generation);
    w.le32(zero32);
    if (c.local_key) {
        w.bytes(*c.local_key);
        w.bytes(*c.network_key);
    }
    return out;
}

auto decode_copy_volume(std::span<const std::byte> body) noexcept
    -> std::expected<CopyVolume, BodyError> {
    if (body.size() != copy_volume_start_size) {
        if (auto ok = check_size(body, copy_volume_head_size); !ok) {
            return std::unexpected(ok.error());
        }
    }
    wire::Reader r{body};
    const auto op = r.u8().value_or(0);
    const auto direction = r.u8().value_or(0);
    if (r.le16().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!valid_copy_op(op) || !valid_copy_direction(direction)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    CopyVolume c{.op = static_cast<CopyOp>(op),
                 .direction = static_cast<CopyDirection>(direction),
                 .mib_per_s = r.le32().value_or(0),
                 .local_volume_id = r.le64().value_or(0),
                 .network_volume_id = r.le64().value_or(0),
                 .attachment_id = r.le64().value_or(0),
                 .generation = r.le32().value_or(0),
                 .local_key = std::nullopt,
                 .network_key = std::nullopt};
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (body.size() == copy_volume_start_size) {
        const auto keys = r.rest();
        c.local_key = keys.first<volume_key_size>();
        c.network_key = keys.subspan<volume_key_size, volume_key_size>();
    }
    if (auto ok = check_copy_volume(c); !ok) {
        return std::unexpected(ok.error());
    }
    return c;
}

auto encode_copy_answer(const CopyAnswer& a) -> std::expected<std::vector<std::byte>, BodyError> {
    if (!valid_copy_state(std::to_underlying(a.state)) ||
        !valid_copy_failure(std::to_underlying(a.failure)) ||
        ((a.failure != CopyVolumeFailure::none) != (a.state == CopyVolumeState::failed))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (a.done_bytes > a.total_bytes || a.written_bytes > a.total_bytes) {
        return std::unexpected(BodyError::bad_geometry);
    }
    std::vector<std::byte> out;
    out.reserve(copy_volume_answer_size);
    wire::Writer w{out};
    w.u8(std::to_underlying(a.state));
    w.u8(std::to_underlying(a.failure));
    w.le16(zero16);
    w.le32(zero32);
    w.le64(a.total_bytes);
    w.le64(a.done_bytes);
    w.le64(a.written_bytes);
    return out;
}

auto decode_copy_answer(std::span<const std::byte> body) noexcept
    -> std::expected<CopyAnswer, BodyError> {
    if (auto ok = check_size(body, copy_volume_answer_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto state = r.u8().value_or(0xFF);
    const auto failure = r.u8().value_or(0xFF);
    if (r.le16().value_or(1) != 0 || r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!valid_copy_state(state) || !valid_copy_failure(failure) ||
        ((failure != 0) != (state == std::to_underlying(CopyVolumeState::failed)))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    CopyAnswer a{.state = static_cast<CopyVolumeState>(state),
                 .failure = static_cast<CopyVolumeFailure>(failure),
                 .total_bytes = r.le64().value_or(0),
                 .done_bytes = r.le64().value_or(0),
                 .written_bytes = r.le64().value_or(0)};
    if (a.done_bytes > a.total_bytes || a.written_bytes > a.total_bytes) {
        return std::unexpected(BodyError::bad_geometry);
    }
    return a;
}

auto encode_cert_answer(const CertAnswer& a) -> std::expected<std::vector<std::byte>, BodyError> {
    if (!enrolls(a.role)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (a.csr.size() > max_csr) {
        return std::unexpected(BodyError::bad_csr);
    }
    std::vector<std::byte> out;
    out.reserve(cert_answer_head_size + a.csr.size());
    wire::Writer w{out};
    w.u8(static_cast<std::uint8_t>(a.role));
    w.u8(0);
    w.le16(static_cast<std::uint16_t>(a.csr.size()));
    w.bytes(a.csr);
    return out;
}

auto decode_cert_answer(std::span<const std::byte> body) noexcept
    -> std::expected<CertAnswer, BodyError> {
    if (body.size() < cert_answer_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    const auto role = static_cast<Role>(r.u8().value_or(0));
    const auto reserved = r.u8().value_or(0);
    const auto len = r.le16().value_or(0);
    if (reserved != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!enrolls(role)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (len > max_csr) {
        return std::unexpected(BodyError::bad_csr);
    }
    if (r.remaining() < len) {
        return std::unexpected(BodyError::truncated);
    }
    if (r.remaining() > len) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    return CertAnswer{.role = role, .csr = r.rest()};
}

auto ReportQueue::push(std::uint64_t seq, std::vector<std::byte> report) -> bool {
    if (seq == 0 || report.empty() || report.size() > max_role_report) {
        return false;
    }
    if (_limit == 0) {
        ++_dropped;
        return true;
    }
    while (_reports.size() >= _limit) {
        _reports.pop_front();
        ++_dropped;
    }
    _reports.push_back({.seq = seq, .bytes = std::move(report)});
    return true;
}

auto ReportQueue::serve(const ReportRequest& request) -> std::expected<ReportChunk, Status> {
    if (!_reports.empty() && request.ack != 0 && _reports.front().seq == request.ack) {
        _reports.pop_front();
    }
    if (_reports.empty()) {
        if (request.offset != 0) {
            return std::unexpected(Status::bad_request);
        }
        return ReportChunk{};
    }
    const auto& head = _reports.front();
    if (request.offset >= head.bytes.size()) {
        return std::unexpected(Status::bad_request);
    }
    const auto n = std::min(max_report_chunk, head.bytes.size() - request.offset);
    return ReportChunk{.report_seq = head.seq,
                       .total = static_cast<std::uint32_t>(head.bytes.size()),
                       .offset = request.offset,
                       .chunk = std::span{head.bytes}.subspan(request.offset, n)};
}

auto encode_usage_request(std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    std::vector<std::byte> out;
    out.reserve(usage_request_size);
    wire::Writer w{out};
    w.le16(cursor);
    w.le16(0);
    return out;
}

auto decode_usage_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint16_t, BodyError> {
    if (auto ok = check_size(body, usage_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto cursor = r.le16().value_or(0);
    if (r.le16().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    return cursor;
}

namespace {

template<typename Entry>
auto usage_key(const Entry& e) noexcept -> std::pair<NicId, std::uint64_t> {
    return {e.nic_id, e.attachment};
}

template<typename Entry>
auto check_usage_entries(std::span<const Entry> entries) noexcept
    -> std::expected<void, BodyError> {
    for (const auto& e : entries) {
        if (e.nic_id == 0 || e.attachment == 0) {
            return std::unexpected(BodyError::zero_id);
        }
        if (e.vni == 0 || e.vni > max_vni) {
            return std::unexpected(BodyError::bad_vni);
        }
    }
    if (std::ranges::adjacent_find(entries, [](const auto& a, const auto& b) {
            return usage_key(a) >= usage_key(b);
        }) != entries.end()) {
        return std::unexpected(BodyError::not_increasing);
    }
    return {};
}

}  // namespace

auto encode_usage_page(const UsagePage& page, std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (page.total > max_usage_entries || page.entries.size() > max_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (std::size_t{cursor} + page.entries.size() > page.total ||
        (page.entries.empty() && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    if (auto ok = check_usage_entries(std::span<const UsageEntry>{page.entries}); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(usage_head_size + (page.entries.size() * usage_entry_size));
    wire::Writer w{out};
    w.le16(page.total);
    w.le16(static_cast<std::uint16_t>(page.entries.size()));
    w.le32(0);
    for (const auto& e : page.entries) {
        w.le64(e.nic_id);
        w.le32(e.vni);
        w.u8(e.detached ? usage_detached : zero8);
        w.u8(zero8);
        w.le16(0);
        w.le64(e.attachment);
        for (const std::uint64_t v :
             {e.frames, e.bytes, e.replicas_remote, e.replica_bytes_remote, e.replicas_local,
              e.replica_bytes_local, e.drop_policy, e.drop_rate, e.drop_fanout}) {
            w.le64(v);
        }
    }
    return out;
}

auto decode_usage_page(std::span<const std::byte> body, std::uint16_t cursor)
    -> std::expected<UsagePage, BodyError> {
    if (body.size() < usage_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    UsagePage page;
    page.total = r.le16().value_or(0);
    const std::size_t count = r.le16().value_or(0);
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (page.total > max_usage_entries || count > max_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(body, usage_head_size + (count * usage_entry_size)); !ok) {
        return std::unexpected(ok.error());
    }
    if (std::size_t{cursor} + count > page.total || (count == 0 && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    page.entries.resize(count);
    for (auto& e : page.entries) {
        e.nic_id = r.le64().value_or(0);
        e.vni = r.le32().value_or(0);
        const auto flags = r.u8().value_or(0);
        const auto pad8 = r.u8().value_or(0);
        const auto pad16 = r.le16().value_or(0);
        if ((flags & ~usage_detached) != 0 || pad8 != 0 || pad16 != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        e.detached = (flags & usage_detached) != 0;
        e.attachment = r.le64().value_or(0);
        for (std::uint64_t* v :
             {&e.frames, &e.bytes, &e.replicas_remote, &e.replica_bytes_remote, &e.replicas_local,
              &e.replica_bytes_local, &e.drop_policy, &e.drop_rate, &e.drop_fanout}) {
            *v = r.le64().value_or(0);
        }
    }
    if (auto ok = check_usage_entries(std::span<const UsageEntry>{page.entries}); !ok) {
        return std::unexpected(ok.error());
    }
    return page;
}

namespace {

// The security usage page's head, its bounds and the cursor check.
// Returns the entry count.
auto usage_head(std::span<const std::byte> body, wire::Reader& r, std::uint16_t cursor,
                std::size_t entry_size, std::size_t page_size, std::uint16_t& total)
    -> std::expected<std::size_t, BodyError> {
    if (body.size() < usage_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    total = r.le16().value_or(0);
    const std::size_t count = r.le16().value_or(0);
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (total > max_usage_entries || count > page_size) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(body, usage_head_size + (count * entry_size)); !ok) {
        return std::unexpected(ok.error());
    }
    if (std::size_t{cursor} + count > total || (count == 0 && total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return count;
}

}  // namespace

auto encode_security_usage_page(const SecurityUsagePage& page, std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (page.total > max_usage_entries || page.entries.size() > max_security_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (std::size_t{cursor} + page.entries.size() > page.total ||
        (page.entries.empty() && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    if (auto ok = check_usage_entries(std::span<const SecurityUsageEntry>{page.entries}); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(usage_head_size + (page.entries.size() * security_usage_entry_size));
    wire::Writer w{out};
    w.le16(page.total);
    w.le16(static_cast<std::uint16_t>(page.entries.size()));
    w.le32(0);
    for (const auto& e : page.entries) {
        w.le64(e.nic_id);
        w.le32(e.vni);
        w.u8(e.detached ? usage_detached : zero8);
        w.u8(zero8);
        w.le16(0);
        w.le64(e.attachment);
        for (const std::uint64_t v :
             {e.allowed_out, e.allowed_in, e.drop_out_rule, e.drop_in_rule, e.drop_no_group,
              e.drop_fragment, e.drop_flow_limit, e.drop_flow_budget, e.flows_evicted}) {
            w.le64(v);
        }
        w.le32(e.flows_in_use);
        w.le32(0);
    }
    return out;
}

auto decode_security_usage_page(std::span<const std::byte> body, std::uint16_t cursor)
    -> std::expected<SecurityUsagePage, BodyError> {
    wire::Reader r{body};
    SecurityUsagePage page;
    const auto count =
        usage_head(body, r, cursor, security_usage_entry_size, max_security_usage_page, page.total);
    if (!count) {
        return std::unexpected(count.error());
    }
    page.entries.resize(*count);
    for (auto& e : page.entries) {
        e.nic_id = r.le64().value_or(0);
        e.vni = r.le32().value_or(0);
        const auto flags = r.u8().value_or(0);
        const auto pad8 = r.u8().value_or(0);
        const auto pad16 = r.le16().value_or(0);
        if ((flags & ~usage_detached) != 0 || pad8 != 0 || pad16 != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        e.detached = (flags & usage_detached) != 0;
        e.attachment = r.le64().value_or(0);
        for (std::uint64_t* v :
             {&e.allowed_out, &e.allowed_in, &e.drop_out_rule, &e.drop_in_rule, &e.drop_no_group,
              &e.drop_fragment, &e.drop_flow_limit, &e.drop_flow_budget, &e.flows_evicted}) {
            *v = r.le64().value_or(0);
        }
        e.flows_in_use = r.le32().value_or(0);
        if (r.le32().value_or(1) != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
    }
    if (auto ok = check_usage_entries(std::span<const SecurityUsageEntry>{page.entries}); !ok) {
        return std::unexpected(ok.error());
    }
    return page;
}

namespace {

auto membership_key(const MembershipEntry& e) noexcept {
    return std::tuple{e.nic_id, e.ipv6, e.group};
}

auto check_membership_entries(std::span<const MembershipEntry> entries) noexcept
    -> std::expected<void, BodyError> {
    for (const auto& e : entries) {
        if (e.nic_id == 0) {
            return std::unexpected(BodyError::zero_id);
        }
        if (e.vni == 0 || e.vni > max_vni) {
            return std::unexpected(BodyError::bad_vni);
        }
        if (!e.ipv6 && std::ranges::any_of(std::span{e.group}.subspan(4),
                                           [](std::byte b) { return b != std::byte{0}; })) {
            return std::unexpected(BodyError::bad_group);
        }
    }
    if (std::ranges::adjacent_find(entries, [](const auto& a, const auto& b) {
            return membership_key(a) >= membership_key(b);
        }) != entries.end()) {
        return std::unexpected(BodyError::not_increasing);
    }
    return {};
}

constexpr std::uint8_t family_ipv4 = 4;
constexpr std::uint8_t family_ipv6 = 6;

}  // namespace

auto MembershipPager::take(std::uint32_t generation, Snapshot fresh) -> void {
    std::ranges::sort(fresh, {}, membership_key);
    const auto dup = std::ranges::unique(fresh, {}, membership_key);
    fresh.erase(dup.begin(), dup.end());
    if (fresh.size() > max_memberships) {
        fresh.resize(max_memberships);
    }
    _generation = generation;
    _snapshot = std::move(fresh);
    _open = true;
}

auto MembershipPager::serve(std::uint16_t cursor) -> std::expected<MembershipPage, Status> {
    const std::size_t total = _snapshot.size();
    if (!_open || cursor > total || (cursor == total && cursor != 0)) {
        return std::unexpected(Status::bad_request);
    }
    const std::size_t count = std::min(max_membership_page, total - cursor);
    MembershipPage page{.generation = _generation,
                        .unchanged = false,
                        .total = static_cast<std::uint16_t>(total),
                        .entries = {}};
    const auto first = _snapshot.begin() + cursor;
    page.entries.assign(first, first + static_cast<std::ptrdiff_t>(count));
    if (cursor + count == total) {
        _open = false;
    }
    return page;
}

// ---- edge_status and edge_usage --------------------------------------------

namespace {

auto check_edge_status(const EdgeStatus& st) noexcept -> std::expected<void, BodyError> {
    if (st.epoch == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (st.capacity == 0 || st.entries > st.capacity) {
        return std::unexpected(BodyError::too_many_entries);
    }
    return {};
}

// The proto edge_usage rules (family, unicast address, strictly increasing
// order) applied to a page.
auto check_edge_entries(std::span<const proto::EdgeUsageEntry> entries)
    -> std::expected<void, BodyError> {
    const proto::EdgeUsage probe{
        .slot = 0, .epoch = 1, .entries = {entries.begin(), entries.end()}};
    auto ok = proto::detail::check_body(probe);
    if (ok) {
        return {};
    }
    return std::unexpected(ok.error() == proto::DecodeError::not_ascending
                               ? BodyError::not_increasing
                               : BodyError::bad_address);
}

auto edge_key(const proto::EdgeUsageEntry& e) noexcept {
    return std::pair{e.family, e.address};
}

}  // namespace

auto EdgeUsagePager::take(Snapshot fresh) -> void {
    std::ranges::sort(fresh, {}, edge_key);
    const auto dup = std::ranges::unique(fresh, {}, edge_key);
    fresh.erase(dup.begin(), dup.end());
    if (fresh.size() > max_edge_usage_total) {
        fresh.resize(max_edge_usage_total);
    }
    _snapshot = std::move(fresh);
    _open = true;
}

auto EdgeUsagePager::serve(std::uint32_t cursor) -> std::expected<EdgeUsagePage, Status> {
    const std::size_t total = _snapshot.size();
    if (!_open || cursor > total || (cursor == total && cursor != 0)) {
        return std::unexpected(Status::bad_request);
    }
    const std::size_t count = std::min(max_edge_usage_page, total - cursor);
    EdgeUsagePage page{.total = static_cast<std::uint32_t>(total), .entries = {}};
    const auto first = _snapshot.begin() + static_cast<std::ptrdiff_t>(cursor);
    page.entries.assign(first, first + static_cast<std::ptrdiff_t>(count));
    if (cursor + count == total) {
        _open = false;
    }
    return page;
}

auto encode_edge_status(const EdgeStatus& status)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_edge_status(status); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(edge_status_body_size);
    wire::Writer w{out};
    w.le64(status.snapshot_id);
    w.le64(status.applied_sequence);
    w.le32(status.entries);
    w.le32(status.capacity);
    w.u8(static_cast<std::uint8_t>((status.gap ? edge_status_gap : 0U) |
                                   (status.overflow ? edge_status_overflow : 0U)));
    w.bytes(std::array<std::byte, 7>{});
    w.le64(status.epoch);
    return out;
}

auto decode_edge_status(std::span<const std::byte> body) -> std::expected<EdgeStatus, BodyError> {
    if (auto ok = check_size(body, edge_status_body_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    EdgeStatus st;
    st.snapshot_id = r.le64().value_or(0);
    st.applied_sequence = r.le64().value_or(0);
    st.entries = r.le32().value_or(0);
    st.capacity = r.le32().value_or(0);
    const auto flags = r.u8().value_or(0);
    const auto pad = r.bytes(7).value_or(std::span<const std::byte>{});
    st.epoch = r.le64().value_or(0);
    if ((flags & ~(edge_status_gap | edge_status_overflow)) != 0 ||
        std::ranges::any_of(pad, [](std::byte b) { return b != std::byte{0}; })) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    st.gap = (flags & edge_status_gap) != 0;
    st.overflow = (flags & edge_status_overflow) != 0;
    if (auto ok = check_edge_status(st); !ok) {
        return std::unexpected(ok.error());
    }
    return st;
}

auto encode_edge_usage_request(std::uint32_t cursor) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(edge_usage_request_size);
    wire::Writer w{out};
    w.le32(cursor);
    w.le32(0);
    return out;
}

auto decode_edge_usage_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint32_t, BodyError> {
    if (auto ok = check_size(body, edge_usage_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const std::uint32_t cursor = r.le32().value_or(0);
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (cursor > max_edge_usage_total) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return cursor;
}

auto encode_edge_usage_page(const EdgeUsagePage& page, std::uint32_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (page.total > max_edge_usage_total || page.entries.size() > max_edge_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (std::size_t{cursor} + page.entries.size() > page.total ||
        (page.entries.empty() && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    if (auto ok = check_edge_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(edge_usage_head_size + (page.entries.size() * edge_usage_entry_size));
    wire::Writer w{out};
    w.le32(page.total);
    w.le16(static_cast<std::uint16_t>(page.entries.size()));
    w.le16(0);
    for (const auto& e : page.entries) {
        w.u8(e.family);
        w.bytes(std::array<std::byte, 7>{});
        w.bytes(e.address);
        for (const std::uint64_t v :
             {e.packets_out, e.bytes_out, e.packets_in, e.bytes_in, e.drops_rate, e.drops_ttl,
              e.drops_too_big, e.drops_no_block}) {
            w.le64(v);
        }
    }
    return out;
}

auto decode_edge_usage_page(std::span<const std::byte> body, std::uint32_t cursor)
    -> std::expected<EdgeUsagePage, BodyError> {
    if (body.size() < edge_usage_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    EdgeUsagePage page;
    page.total = r.le32().value_or(0);
    const std::size_t count = r.le16().value_or(0);
    if (r.le16().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (page.total > max_edge_usage_total || count > max_edge_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(body, edge_usage_head_size + (count * edge_usage_entry_size)); !ok) {
        return std::unexpected(ok.error());
    }
    if (std::size_t{cursor} + count > page.total || (count == 0 && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    page.entries.resize(count);
    for (auto& e : page.entries) {
        e.family = r.u8().value_or(0);
        const auto pad = r.bytes(7).value_or(std::span<const std::byte>{});
        if (std::ranges::any_of(pad, [](std::byte b) { return b != std::byte{0}; })) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        std::ranges::copy(r.bytes(e.address.size()).value_or(std::span<const std::byte>{}),
                          e.address.begin());
        for (std::uint64_t* v :
             {&e.packets_out, &e.bytes_out, &e.packets_in, &e.bytes_in, &e.drops_rate, &e.drops_ttl,
              &e.drops_too_big, &e.drops_no_block}) {
            *v = r.le64().value_or(0);
        }
    }
    if (auto ok = check_edge_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    return page;
}

// ---- stream_status ----------------------------------------------------------

namespace {

// The proto stream_status rules (VNI range, known flags, strictly
// increasing VNI) applied to a page.
auto check_stream_entries(std::span<const proto::StreamVniStatus> entries)
    -> std::expected<void, BodyError> {
    const proto::StreamStatus probe{
        .slot = 0, .page = 0, .pages = 1, .role = {}, .vnis = {entries.begin(), entries.end()}};
    auto ok = proto::detail::check_body(probe);
    if (ok) {
        return {};
    }
    switch (ok.error()) {
        case proto::DecodeError::not_ascending:
            return std::unexpected(BodyError::not_increasing);
        case proto::DecodeError::bad_vni:
            return std::unexpected(BodyError::bad_vni);
        case proto::DecodeError::unknown_value:
            return std::unexpected(BodyError::reserved_not_zero);
        default:
            return std::unexpected(BodyError::too_many_entries);
    }
}

auto write_stream_role(wire::Writer& w, const proto::StreamRoleStatus& role) -> void {
    for (const proto::StreamBudget* b :
         {&role.nic_entries, &role.held_deltas, &role.certified_peers, &role.credentials,
          &role.lookup_cache}) {
        w.le32(b->use);
        w.le32(b->budget);
    }
    w.le32(role.pending_notices);
    w.le32(0);
    w.le64(role.refused);
    w.le64(role.over_budget);
    w.le64(role.deltas_dropped);
    w.le64(role.bulk_fallbacks);
    w.le64(role.bulk_bytes);
    w.le64(role.bulk_fetch_ms);
    w.le64(role.bulk_failures);
}

}  // namespace

auto StreamStatusPager::take(Snapshot fresh) -> void {
    std::ranges::sort(fresh.vnis, {}, &proto::StreamVniStatus::vni);
    const auto dup = std::ranges::unique(fresh.vnis, {}, &proto::StreamVniStatus::vni);
    fresh.vnis.erase(dup.begin(), dup.end());
    if (fresh.vnis.size() > max_stream_status_total) {
        fresh.vnis.resize(max_stream_status_total);
    }
    _snapshot = std::move(fresh);
    _open = true;
}

auto StreamStatusPager::serve(std::uint32_t cursor) -> std::expected<StreamStatusPage, Status> {
    const std::size_t total = _snapshot.vnis.size();
    if (!_open || cursor > total || (cursor == total && cursor != 0)) {
        return std::unexpected(Status::bad_request);
    }
    const std::size_t count = std::min(max_stream_status_page, total - cursor);
    StreamStatusPage page{
        .total = static_cast<std::uint32_t>(total), .role = _snapshot.role, .entries = {}};
    const auto first = _snapshot.vnis.begin() + static_cast<std::ptrdiff_t>(cursor);
    page.entries.assign(first, first + static_cast<std::ptrdiff_t>(count));
    if (cursor + count == total) {
        _open = false;
    }
    return page;
}

auto encode_stream_status_request(std::uint32_t cursor) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(stream_status_request_size);
    wire::Writer w{out};
    w.le32(cursor);
    w.le32(0);
    return out;
}

auto decode_stream_status_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint32_t, BodyError> {
    if (auto ok = check_size(body, stream_status_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const std::uint32_t cursor = r.le32().value_or(0);
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (cursor > max_stream_status_total) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return cursor;
}

auto encode_stream_status_page(const StreamStatusPage& page, std::uint32_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (page.total > max_stream_status_total || page.entries.size() > max_stream_status_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (std::size_t{cursor} + page.entries.size() > page.total ||
        (page.entries.empty() && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    if (auto ok = check_stream_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(stream_status_head_size + (page.entries.size() * proto::stream_status_entry_size));
    wire::Writer w{out};
    w.le32(page.total);
    w.le16(static_cast<std::uint16_t>(page.entries.size()));
    w.u8(page.role.bulk_up ? proto::stream_status_bulk_up : std::uint8_t{0});
    w.u8(0);
    write_stream_role(w, page.role);
    for (const auto& e : page.entries) {
        w.le32(e.vni);
        w.le32(e.incarnation);
        w.le64(e.sequence);
        w.u8(e.flags);
        w.u8(0);
        w.le16(0);
        w.le32(e.oldest_hold_ms);
    }
    return out;
}

auto decode_stream_status_page(std::span<const std::byte> body, std::uint32_t cursor)
    -> std::expected<StreamStatusPage, BodyError> {
    if (body.size() < stream_status_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    StreamStatusPage page;
    page.total = r.le32().value_or(0);
    const std::size_t count = r.le16().value_or(0);
    const auto flags = r.u8().value_or(0xFF);
    if ((flags & ~proto::stream_status_bulk_up) != 0 || r.u8().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    page.role.bulk_up = (flags & proto::stream_status_bulk_up) != 0;
    for (proto::StreamBudget* b :
         {&page.role.nic_entries, &page.role.held_deltas, &page.role.certified_peers,
          &page.role.credentials, &page.role.lookup_cache}) {
        b->use = r.le32().value_or(0);
        b->budget = r.le32().value_or(0);
    }
    page.role.pending_notices = r.le32().value_or(0);
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    page.role.refused = r.le64().value_or(0);
    page.role.over_budget = r.le64().value_or(0);
    page.role.deltas_dropped = r.le64().value_or(0);
    page.role.bulk_fallbacks = r.le64().value_or(0);
    page.role.bulk_bytes = r.le64().value_or(0);
    page.role.bulk_fetch_ms = r.le64().value_or(0);
    page.role.bulk_failures = r.le64().value_or(0);
    if (page.total > max_stream_status_total || count > max_stream_status_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok =
            check_size(body, stream_status_head_size + (count * proto::stream_status_entry_size));
        !ok) {
        return std::unexpected(ok.error());
    }
    if (std::size_t{cursor} + count > page.total || (count == 0 && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    page.entries.resize(count);
    for (auto& e : page.entries) {
        e.vni = r.le32().value_or(0);
        e.incarnation = r.le32().value_or(0);
        e.sequence = r.le64().value_or(0);
        e.flags = r.u8().value_or(0);
        if (r.u8().value_or(1) != 0 || r.le16().value_or(1) != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        e.oldest_hold_ms = r.le32().value_or(0);
    }
    if (auto ok = check_stream_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    return page;
}

// ---- nat_usage --------------------------------------------------------------

namespace {

// The proto nat_usage rules (non-zero gateway, VNI range, blocks and
// busiest within bounds, strictly increasing gateway_id) applied to a page.
auto check_nat_entries(std::span<const proto::NatUsageEntry> entries)
    -> std::expected<void, BodyError> {
    const proto::NatUsage probe{.slot = 0, .epoch = 1, .entries = {entries.begin(), entries.end()}};
    auto ok = proto::detail::check_body(probe);
    if (ok) {
        return {};
    }
    switch (ok.error()) {
        case proto::DecodeError::not_ascending:
            return std::unexpected(BodyError::not_increasing);
        case proto::DecodeError::bad_id:
            return std::unexpected(BodyError::zero_id);
        case proto::DecodeError::bad_vni:
            return std::unexpected(BodyError::bad_vni);
        default:
            return std::unexpected(BodyError::too_many_entries);
    }
}

}  // namespace

auto NatUsagePager::take(Snapshot fresh) -> void {
    std::ranges::sort(fresh, {}, &proto::NatUsageEntry::gateway_id);
    const auto dup = std::ranges::unique(fresh, {}, &proto::NatUsageEntry::gateway_id);
    fresh.erase(dup.begin(), dup.end());
    if (fresh.size() > max_nat_usage_total) {
        fresh.resize(max_nat_usage_total);
    }
    _snapshot = std::move(fresh);
    _open = true;
}

auto NatUsagePager::serve(std::uint32_t cursor) -> std::expected<NatUsagePage, Status> {
    const std::size_t total = _snapshot.size();
    if (!_open || cursor > total || (cursor == total && cursor != 0)) {
        return std::unexpected(Status::bad_request);
    }
    const std::size_t count = std::min(max_nat_usage_page, total - cursor);
    NatUsagePage page{.total = static_cast<std::uint32_t>(total), .epoch = _epoch, .entries = {}};
    const auto first = _snapshot.begin() + static_cast<std::ptrdiff_t>(cursor);
    page.entries.assign(first, first + static_cast<std::ptrdiff_t>(count));
    if (cursor + count == total) {
        _open = false;
    }
    return page;
}

auto encode_nat_usage_request(std::uint32_t cursor) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(nat_usage_request_size);
    wire::Writer w{out};
    w.le32(cursor);
    w.le32(0);
    return out;
}

auto decode_nat_usage_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint32_t, BodyError> {
    if (auto ok = check_size(body, nat_usage_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const std::uint32_t cursor = r.le32().value_or(0);
    if (r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (cursor > max_nat_usage_total) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return cursor;
}

auto encode_nat_usage_page(const NatUsagePage& page, std::uint32_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (page.epoch == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (page.total > max_nat_usage_total || page.entries.size() > max_nat_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (std::size_t{cursor} + page.entries.size() > page.total ||
        (page.entries.empty() && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    if (auto ok = check_nat_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(nat_usage_head_size + (page.entries.size() * nat_usage_entry_size));
    wire::Writer w{out};
    w.le32(page.total);
    w.le16(static_cast<std::uint16_t>(page.entries.size()));
    w.le16(0);
    w.le64(page.epoch);
    for (const auto& e : page.entries) {
        w.le64(e.gateway_id);
        w.le32(e.vni);
        w.le16(e.blocks_held);
        w.u8(e.pressure ? proto::nat_usage_pressure : std::uint8_t{0});
        w.u8(0);
        w.le32(e.flows_in_use);
        w.le32(e.busiest_ports);
        w.le64(e.drop_nat_ports);
        w.le64(e.drop_nat_protocol);
    }
    return out;
}

auto decode_nat_usage_page(std::span<const std::byte> body, std::uint32_t cursor)
    -> std::expected<NatUsagePage, BodyError> {
    if (body.size() < nat_usage_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    NatUsagePage page;
    page.total = r.le32().value_or(0);
    const std::size_t count = r.le16().value_or(0);
    if (r.le16().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    page.epoch = r.le64().value_or(0);
    if (page.epoch == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (page.total > max_nat_usage_total || count > max_nat_usage_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(body, nat_usage_head_size + (count * nat_usage_entry_size)); !ok) {
        return std::unexpected(ok.error());
    }
    if (std::size_t{cursor} + count > page.total || (count == 0 && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    page.entries.resize(count);
    for (auto& e : page.entries) {
        e.gateway_id = r.le64().value_or(0);
        e.vni = r.le32().value_or(0);
        e.blocks_held = r.le16().value_or(0);
        const auto flags = r.u8().value_or(0);
        if ((flags & ~proto::nat_usage_pressure) != 0 || r.u8().value_or(1) != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        e.pressure = (flags & proto::nat_usage_pressure) != 0;
        e.flows_in_use = r.le32().value_or(0);
        e.busiest_ports = r.le32().value_or(0);
        e.drop_nat_ports = r.le64().value_or(0);
        e.drop_nat_protocol = r.le64().value_or(0);
    }
    if (auto ok = check_nat_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    return page;
}

auto encode_membership_request(const MembershipRequest& request)
    -> std::expected<std::vector<std::byte>, BodyError> {
    std::vector<std::byte> out;
    out.reserve(membership_request_size);
    wire::Writer w{out};
    w.le16(request.cursor);
    w.le16(request.since ? membership_since : std::uint16_t{0});
    w.le32(request.since.value_or(0));
    return out;
}

auto decode_membership_request(std::span<const std::byte> body) noexcept
    -> std::expected<MembershipRequest, BodyError> {
    if (auto ok = check_size(body, membership_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    MembershipRequest request;
    request.cursor = r.le16().value_or(0);
    const auto flags = r.le16().value_or(0);
    const auto since = r.le32().value_or(0);
    if ((flags & ~membership_since) != 0 || ((flags & membership_since) == 0 && since != 0)) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if ((flags & membership_since) != 0) {
        request.since = since;
    }
    return request;
}

auto encode_membership_page(const MembershipPage& page, std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (page.total > max_memberships || page.entries.size() > max_membership_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if ((page.unchanged && (cursor != 0 || page.total != 0 || !page.entries.empty())) ||
        std::size_t{cursor} + page.entries.size() > page.total ||
        (page.entries.empty() && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    if (auto ok = check_membership_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(membership_head_size + (page.entries.size() * membership_entry_size));
    wire::Writer w{out};
    w.le32(page.generation);
    w.le16(page.total);
    w.le16(static_cast<std::uint16_t>(page.entries.size()));
    w.u8(page.unchanged ? membership_unchanged : zero8);
    w.u8(zero8);
    w.le16(0);
    for (const auto& e : page.entries) {
        w.le64(e.nic_id);
        w.le32(e.vni);
        w.u8(e.ipv6 ? family_ipv6 : family_ipv4);
        w.u8(zero8);
        w.le16(0);
        w.bytes(e.group);
    }
    return out;
}

auto decode_membership_page(std::span<const std::byte> body, std::uint16_t cursor)
    -> std::expected<MembershipPage, BodyError> {
    if (body.size() < membership_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    MembershipPage page;
    page.generation = r.le32().value_or(0);
    page.total = r.le16().value_or(0);
    const std::size_t count = r.le16().value_or(0);
    const auto flags = r.u8().value_or(0xFF);
    const auto pad8 = r.u8().value_or(1);
    const auto pad16 = r.le16().value_or(1);
    if ((flags & ~membership_unchanged) != 0 || pad8 != 0 || pad16 != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    page.unchanged = (flags & membership_unchanged) != 0;
    if (page.total > max_memberships || count > max_membership_page) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(body, membership_head_size + (count * membership_entry_size)); !ok) {
        return std::unexpected(ok.error());
    }
    if ((page.unchanged && (cursor != 0 || page.total != 0 || count != 0)) ||
        std::size_t{cursor} + count > page.total || (count == 0 && page.total != 0)) {
        return std::unexpected(BodyError::bad_chunk);
    }
    page.entries.resize(count);
    for (auto& e : page.entries) {
        e.nic_id = r.le64().value_or(0);
        e.vni = r.le32().value_or(0);
        const auto family = r.u8().value_or(0);
        const auto p8 = r.u8().value_or(1);
        const auto p16 = r.le16().value_or(1);
        if (p8 != 0 || p16 != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        if (family != family_ipv4 && family != family_ipv6) {
            return std::unexpected(BodyError::bad_group);
        }
        e.ipv6 = family == family_ipv6;
        const auto group = r.bytes(e.group.size());
        if (!group) {
            return std::unexpected(BodyError::truncated);
        }
        std::ranges::copy(*group, e.group.begin());
    }
    if (auto ok = check_membership_entries(page.entries); !ok) {
        return std::unexpected(ok.error());
    }
    return page;
}

auto encode_health(const Health& h) -> std::expected<std::vector<std::byte>, BodyError> {
    if (!known_health(std::to_underlying(h.state))) {
        return std::unexpected(BodyError::unknown_enum);
    }
    std::vector<std::byte> out;
    out.reserve(health_body_size);
    wire::Writer w{out};
    w.u8(std::to_underlying(h.state));
    w.u8(zero8);
    w.le16(h.fault_code);
    w.le32(h.uptime_seconds);
    return out;
}

auto decode_health(std::span<const std::byte> body) noexcept -> std::expected<Health, BodyError> {
    if (auto ok = check_size(body, health_body_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto state = r.u8().value_or(0);
    const auto reserved = r.u8().value_or(0);
    Health h;
    h.fault_code = r.le16().value_or(0);
    h.uptime_seconds = r.le32().value_or(0);
    if (reserved != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (!known_health(state)) {
        return std::unexpected(BodyError::unknown_enum);
    }
    h.state = static_cast<HealthState>(state);
    return h;
}

// ---- Names ----------------------------------------------------------------

auto to_string(Status s) noexcept -> const char* {
    switch (s) {
        case Status::ok:
            return "ok";
        case Status::unknown_function:
            return "unknown_function";
        case Status::wrong_type:
            return "wrong_type";
        case Status::bad_request:
            return "bad_request";
        case Status::busy:
            return "busy";
        case Status::failed:
            return "failed";
        case Status::unsupported:
            return "unsupported";
    }
    return "unknown";
}

auto to_string(Role r) noexcept -> const char* {
    switch (r) {
        case Role::net:
            return "net";
        case Role::blk:
            return "blk";
        case Role::gpu:
            return "gpu";
        case Role::hold:
            return "hold";
        case Role::khold:
            return "khold";
        case Role::edge:
            return "edge";
    }
    return "unknown";
}

auto to_string(HealthState h) noexcept -> const char* {
    switch (h) {
        case HealthState::ok:
            return "ok";
        case HealthState::degraded:
            return "degraded";
        case HealthState::faulted:
            return "faulted";
    }
    return "unknown";
}

auto to_string(BodyError e) noexcept -> const char* {
    switch (e) {
        case BodyError::truncated:
            return "truncated";
        case BodyError::trailing_bytes:
            return "trailing_bytes";
        case BodyError::reserved_not_zero:
            return "reserved_not_zero";
        case BodyError::unknown_enum:
            return "unknown_enum";
        case BodyError::zero_id:
            return "zero_id";
        case BodyError::bad_vni:
            return "bad_vni";
        case BodyError::bad_mac:
            return "bad_mac";
        case BodyError::bad_vtep:
            return "bad_vtep";
        case BodyError::type_mismatch:
            return "type_mismatch";
        case BodyError::not_increasing:
            return "not_increasing";
        case BodyError::too_many_entries:
            return "too_many_entries";
        case BodyError::bad_chunk:
            return "bad_chunk";
        case BodyError::bad_geometry:
            return "bad_geometry";
        case BodyError::bad_key_length:
            return "bad_key_length";
        case BodyError::zero_key:
            return "zero_key";
        case BodyError::bad_image:
            return "bad_image";
        case BodyError::bad_csr:
            return "bad_csr";
        case BodyError::bad_group:
            return "bad_group";
        case BodyError::bad_secret:
            return "bad_secret";
        case BodyError::bad_text:
            return "bad_text";
        case BodyError::bad_address:
            return "bad_address";
        case BodyError::status_with_body:
            return "status_with_body";
    }
    return "unknown";
}

// ---- instance_secrets ------------------------------------------------------------

auto encode_instance_secrets(const InstanceSecrets& s)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (s.nic_id == 0 || s.vm_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (s.secrets.size() > proto::max_instance_secrets) {
        return std::unexpected(BodyError::too_many_entries);
    }
    std::size_t size = instance_secrets_head_size;
    for (std::size_t i = 0; i < s.secrets.size(); ++i) {
        const auto& e = s.secrets[i];
        if (!proto::detail::valid_secret_name(e.name) || e.value.empty() ||
            e.value.size() > proto::max_secret_size || (i > 0 && s.secrets[i - 1].name >= e.name)) {
            return std::unexpected(BodyError::bad_secret);
        }
        size += instance_secret_entry_head_size + e.name.size() + e.value.size();
    }
    std::vector<std::byte> out;
    out.reserve(size);  // never reallocated: no stray copy of a value
    wire::Writer w{out};
    w.le64(s.nic_id);
    w.le64(s.vm_id);
    w.u8(static_cast<std::uint8_t>(s.secrets.size()));
    for (int i = 0; i < 7; ++i) {
        w.u8(0);
    }
    for (const auto& e : s.secrets) {
        w.u8(static_cast<std::uint8_t>(e.name.size()));
        w.u8(0);
        w.le16(static_cast<std::uint16_t>(e.value.size()));
        for (const char c : e.name) {
            w.u8(static_cast<std::uint8_t>(c));
        }
        w.bytes(e.value);
    }
    return out;
}

auto decode_instance_secrets(std::span<const std::byte> frame)
    -> std::expected<InstanceSecrets, BodyError> {
    if (frame.size() > max_instance_secrets_frame) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    wire::Reader r{frame};
    if (r.remaining() < instance_secrets_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    InstanceSecrets s;
    s.nic_id = r.le64().value_or(0);
    s.vm_id = r.le64().value_or(0);
    const auto count = r.u8().value_or(0);
    const auto reserved = r.bytes(7).value_or(std::span<const std::byte>{});
    if (!all_zero(reserved)) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (s.nic_id == 0 || s.vm_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (count > proto::max_instance_secrets) {
        return std::unexpected(BodyError::too_many_entries);
    }
    // On any failure the values decoded so far are wiped.
    auto fail = [&s](BodyError e) -> std::expected<InstanceSecrets, BodyError> {
        wipe(s);
        return std::unexpected(e);
    };
    s.secrets.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (r.remaining() < instance_secret_entry_head_size) {
            return fail(BodyError::truncated);
        }
        const auto name_size = r.u8().value_or(0);
        const auto pad = r.u8().value_or(0);
        const auto value_size = r.le16().value_or(0);
        if (pad != 0) {
            return fail(BodyError::reserved_not_zero);
        }
        auto name = r.bytes(name_size);
        auto value = name ? r.bytes(value_size) : name;
        if (!name || !value) {
            return fail(BodyError::truncated);
        }
        InstanceSecretValue e;
        e.name.reserve(name_size);
        for (const auto b : *name) {
            e.name.push_back(static_cast<char>(b));
        }
        if (!proto::detail::valid_secret_name(e.name) || value_size == 0 ||
            value_size > proto::max_secret_size || (i > 0 && s.secrets.back().name >= e.name)) {
            return fail(BodyError::bad_secret);
        }
        e.value.assign(value->begin(), value->end());
        s.secrets.push_back(std::move(e));
    }
    if (r.remaining() != 0) {
        return fail(BodyError::trailing_bytes);
    }
    return s;
}

auto wipe(InstanceSecrets& s) noexcept -> void {
    for (auto& e : s.secrets) {
        secure_zero(e.value);
    }
    s.secrets.clear();
}

// ---- image_stores -------------------------------------------------------------

namespace {

auto wipe_text(std::string& t) noexcept -> void {
    secure_zero(std::as_writable_bytes(std::span{t.data(), t.size()}));
    t.clear();
}

auto check_image_store(const ImageStoreEntry& e, const ImageStoreEntry* previous) -> bool {
    return e.id != 0 && (previous == nullptr || previous->id < e.id) && !e.text.empty() &&
           e.text.size() <= max_image_store_text && e.ca_pem.size() <= max_image_store_ca;
}

}  // namespace

auto encode_image_stores(const ImageStores& s) -> std::expected<std::vector<std::byte>, BodyError> {
    if (s.stores.size() > max_image_stores) {
        return std::unexpected(BodyError::too_many_entries);
    }
    std::size_t size = image_stores_head_size;
    for (std::size_t i = 0; i < s.stores.size(); ++i) {
        const auto& e = s.stores[i];
        if (!check_image_store(e, i == 0 ? nullptr : &s.stores[i - 1])) {
            return std::unexpected(e.id == 0 ? BodyError::zero_id : BodyError::bad_text);
        }
        size += image_store_entry_head_size + e.text.size() + e.ca_pem.size();
    }
    std::vector<std::byte> out;
    out.reserve(size);  // never reallocated: no stray copy of a key
    wire::Writer w{out};
    w.u8(static_cast<std::uint8_t>(s.stores.size()));
    for (int i = 0; i < 7; ++i) {
        w.u8(0);
    }
    for (const auto& e : s.stores) {
        w.le16(e.id);
        w.le16(static_cast<std::uint16_t>(e.text.size()));
        w.le16(static_cast<std::uint16_t>(e.ca_pem.size()));
        w.le16(0);
        w.bytes(std::as_bytes(std::span{e.text.data(), e.text.size()}));
        w.bytes(std::as_bytes(std::span{e.ca_pem.data(), e.ca_pem.size()}));
    }
    return out;
}

auto decode_image_stores(std::span<const std::byte> frame)
    -> std::expected<ImageStores, BodyError> {
    if (frame.size() > max_image_stores_frame) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    wire::Reader r{frame};
    if (r.remaining() < image_stores_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    const auto count = r.u8().value_or(0);
    const auto reserved = r.bytes(7).value_or(std::span<const std::byte>{});
    if (!all_zero(reserved)) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (count > max_image_stores) {
        return std::unexpected(BodyError::too_many_entries);
    }
    ImageStores s;
    // On any failure the texts decoded so far are wiped.
    auto fail = [&s](BodyError e) -> std::expected<ImageStores, BodyError> {
        wipe(s);
        return std::unexpected(e);
    };
    s.stores.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (r.remaining() < image_store_entry_head_size) {
            return fail(BodyError::truncated);
        }
        ImageStoreEntry e;
        e.id = r.le16().value_or(0);
        const auto text_size = r.le16().value_or(0);
        const auto ca_size = r.le16().value_or(0);
        if (r.le16().value_or(0) != 0) {
            return fail(BodyError::reserved_not_zero);
        }
        auto text = r.bytes(text_size);
        auto ca = text ? r.bytes(ca_size) : text;
        if (!text || !ca) {
            return fail(BodyError::truncated);
        }
        e.text.reserve(text_size);
        for (const auto b : *text) {
            e.text.push_back(static_cast<char>(b));
        }
        for (const auto b : *ca) {
            e.ca_pem.push_back(static_cast<char>(b));
        }
        if (!check_image_store(e, s.stores.empty() ? nullptr : &s.stores.back())) {
            const auto err = e.id == 0 ? BodyError::zero_id : BodyError::bad_text;
            wipe_text(e.text);
            return fail(err);
        }
        s.stores.push_back(std::move(e));
    }
    if (r.remaining() != 0) {
        return fail(BodyError::trailing_bytes);
    }
    return s;
}

auto wipe(ImageStores& s) noexcept -> void {
    for (auto& e : s.stores) {
        wipe_text(e.text);
        wipe_text(e.ca_pem);
    }
    s.stores.clear();
}

// ---- Role identity ----------------------------------------------------------

namespace {

auto check_role_identity(const RoleIdentity& id) -> std::expected<void, BodyError> {
    if (!proto::detail::valid_text(id.serial) || proto::detail::empty_text(id.serial) ||
        !proto::detail::valid_text(id.firmware)) {
        return std::unexpected(BodyError::bad_text);
    }
    if (id.drives.size() > max_role_drives) {
        return std::unexpected(BodyError::too_many_entries);
    }
    for (std::size_t i = 0; i < id.drives.size(); ++i) {
        const auto& d = id.drives[i];
        if (!proto::detail::valid_text(d.serial) || proto::detail::empty_text(d.serial)) {
            return std::unexpected(BodyError::bad_text);
        }
        if (d.size_bytes == 0) {
            return std::unexpected(BodyError::bad_geometry);
        }
        if (i > 0 && id.drives[i - 1].serial >= d.serial) {
            return std::unexpected(BodyError::not_increasing);
        }
    }
    return {};
}

auto read_text(wire::Reader& r) -> proto::IdentityText {
    proto::IdentityText t{};
    const auto bytes = r.bytes(t.size()).value_or(std::span<const std::byte>{});
    std::ranges::transform(bytes, t.begin(), [](std::byte b) { return static_cast<char>(b); });
    return t;
}

auto write_text(wire::Writer& w, const proto::IdentityText& t) -> void {
    std::array<std::byte, proto::identity_text_size> bytes{};
    std::ranges::transform(t, bytes.begin(), [](char c) { return static_cast<std::byte>(c); });
    w.bytes(bytes);
}

}  // namespace

auto encode_role_identity(const RoleIdentity& identity)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_role_identity(identity); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(role_identity_fixed_size + (identity.drives.size() * role_drive_size));
    wire::Writer w{out};
    w.le16(0);
    w.le16(static_cast<std::uint16_t>(identity.drives.size()));
    w.le16(0);
    write_text(w, identity.serial);
    write_text(w, identity.firmware);
    for (const auto& d : identity.drives) {
        write_text(w, d.serial);
        w.le64(d.size_bytes);
    }
    return out;
}

auto decode_role_identity(std::span<const std::byte> body)
    -> std::expected<RoleIdentity, BodyError> {
    if (body.size() < role_identity_fixed_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    const auto reserved1 = r.le16().value_or(0);
    const auto count = r.le16().value_or(0);
    const auto reserved2 = r.le16().value_or(0);
    if (reserved1 != 0 || reserved2 != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (count > max_role_drives) {
        return std::unexpected(BodyError::too_many_entries);
    }
    const auto want = role_identity_fixed_size + (std::size_t{count} * role_drive_size);
    if (body.size() < want) {
        return std::unexpected(BodyError::truncated);
    }
    if (body.size() > want) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    RoleIdentity id;
    id.serial = read_text(r);
    id.firmware = read_text(r);
    id.drives.resize(count);
    for (auto& d : id.drives) {
        d.serial = read_text(r);
        d.size_bytes = r.le64().value_or(0);
    }
    if (auto ok = check_role_identity(id); !ok) {
        return std::unexpected(ok.error());
    }
    return id;
}

auto parse_identity_option(std::string_view flag, std::string_view value, RoleIdentity& out)
    -> std::optional<bool> {
    const auto text = [](std::string_view v, proto::IdentityText& t) {
        if (v.size() > proto::identity_text_size) {
            return false;
        }
        t = proto::identity_text(v);
        return proto::detail::valid_text(t);
    };
    if (flag == "--serial") {
        return text(value, out.serial) && !proto::detail::empty_text(out.serial);
    }
    if (flag == "--firmware") {
        return text(value, out.firmware);
    }
    if (flag == "--drive-serial") {
        const auto colon = value.rfind(':');
        if (colon == std::string_view::npos) {
            return false;
        }
        RoleDrive d;
        const auto size = value.substr(colon + 1);
        const auto [p, ec] = std::from_chars(size.data(), size.data() + size.size(), d.size_bytes);
        if (ec != std::errc{} || p != size.data() + size.size() || d.size_bytes == 0 ||
            !text(value.substr(0, colon), d.serial) || proto::detail::empty_text(d.serial)) {
            return false;
        }
        // Kept in serial order, as the response needs them.
        const auto at = std::ranges::lower_bound(out.drives, d.serial, {}, &RoleDrive::serial);
        if (at != out.drives.end() && at->serial == d.serial) {
            return false;
        }
        if (out.drives.size() >= max_role_drives) {
            return false;
        }
        out.drives.insert(at, d);
        return true;
    }
    return std::nullopt;
}

auto valid_role_identity(const RoleIdentity& identity) -> bool {
    return check_role_identity(identity).has_value();
}

namespace {

auto check_sanitize_status(const SanitizeStatus& st) -> std::expected<void, BodyError> {
    if (st.state != SanitizeState::running && st.state != SanitizeState::done) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (st.state == SanitizeState::running && !st.drives.empty()) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (st.drives.size() > max_role_drives) {
        return std::unexpected(BodyError::too_many_entries);
    }
    for (std::size_t i = 0; i < st.drives.size(); ++i) {
        const auto& d = st.drives[i];
        if (!proto::detail::valid_text(d.serial) || proto::detail::empty_text(d.serial)) {
            return std::unexpected(BodyError::bad_text);
        }
        if (!proto::detail::known(d.result)) {
            return std::unexpected(BodyError::unknown_enum);
        }
        if (i > 0 && st.drives[i - 1].serial >= d.serial) {
            return std::unexpected(BodyError::not_increasing);
        }
    }
    return {};
}

}  // namespace

auto encode_storage_access(const StorageAccessRequest& r)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if ((r.ports & ~storage_port_mask) != 0) {
        return std::unexpected(BodyError::unknown_enum);
    }
    std::vector<std::byte> out;
    out.reserve(storage_access_request_size);
    wire::Writer w{out};
    w.le16(r.fn);
    w.u8(r.ports);
    w.u8(0);
    return out;
}

auto decode_storage_access(std::span<const std::byte> body) noexcept
    -> std::expected<StorageAccessRequest, BodyError> {
    if (auto ok = check_size(body, storage_access_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto fn = r.le16().value_or(0);
    const auto ports = r.u8().value_or(0xFF);
    if (r.u8().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if ((ports & ~storage_port_mask) != 0) {
        return std::unexpected(BodyError::unknown_enum);
    }
    return StorageAccessRequest{.fn = fn, .ports = ports};
}

auto encode_held_functions_request(FunctionNumber from_fn) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(held_functions_request_size);
    wire::Writer w{out};
    w.le16(from_fn);
    w.le16(0);
    return out;
}

auto decode_held_functions_request(std::span<const std::byte> body) noexcept
    -> std::expected<FunctionNumber, BodyError> {
    if (auto ok = check_size(body, held_functions_request_size); !ok) {
        return std::unexpected(ok.error());
    }
    wire::Reader r{body};
    const auto from = r.le16().value_or(0);
    if (r.le16().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    return from;
}

namespace {

auto check_held_functions(const HeldFunctions& held, FunctionNumber from_fn)
    -> std::expected<void, BodyError> {
    if (held.functions.size() > max_held_functions) {
        return std::unexpected(BodyError::too_many_entries);
    }
    std::optional<FunctionNumber> last;
    for (const auto& f : held.functions) {
        if (!known_function_type(std::to_underlying(f.type))) {
            return std::unexpected(BodyError::unknown_enum);
        }
        if (f.vm_id == 0) {
            return std::unexpected(BodyError::zero_id);
        }
        if (f.fn < from_fn || (last && f.fn <= *last)) {
            return std::unexpected(BodyError::not_increasing);
        }
        last = f.fn;
    }
    // More to ask for needs a page to ask after, and a function after it.
    if (held.more && (!last || *last == std::numeric_limits<FunctionNumber>::max())) {
        return std::unexpected(BodyError::bad_chunk);
    }
    return {};
}

}  // namespace

auto encode_held_functions(const HeldFunctions& held, FunctionNumber from_fn)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_held_functions(held, from_fn); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(held_functions_head_size + (held.functions.size() * held_function_size));
    wire::Writer w{out};
    w.le16(static_cast<std::uint16_t>(held.functions.size()));
    w.u8(held.more ? 1 : 0);
    w.bytes(std::array<std::byte, 5>{});
    for (const auto& f : held.functions) {
        w.le16(f.fn);
        w.u8(std::to_underlying(f.type));
        w.u8(0);
        w.le32(0);
        w.le64(f.vm_id);
    }
    return out;
}

auto decode_held_functions(std::span<const std::byte> body, FunctionNumber from_fn)
    -> std::expected<HeldFunctions, BodyError> {
    if (body.size() < held_functions_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    const auto count = r.le16().value_or(0);
    const auto more = r.u8().value_or(0xFF);
    const auto reserved = r.bytes(5).value_or(std::span<const std::byte>{});
    if (std::ranges::any_of(reserved, [](std::byte b) { return b != std::byte{0}; })) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (more > 1) {
        return std::unexpected(BodyError::unknown_enum);
    }
    if (count > max_held_functions) {
        return std::unexpected(BodyError::too_many_entries);
    }
    if (auto ok = check_size(r.rest(), std::size_t{count} * held_function_size); !ok) {
        return std::unexpected(ok.error());
    }
    HeldFunctions held;
    held.more = more == 1;
    held.functions.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto fn = r.le16().value_or(0);
        const auto type = r.u8().value_or(0);
        const auto rsvd8 = r.u8().value_or(1);
        const auto rsvd32 = r.le32().value_or(1);
        const auto vm = r.le64().value_or(0);
        if (rsvd8 != 0 || rsvd32 != 0) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
        if (!known_function_type(type)) {
            return std::unexpected(BodyError::unknown_enum);
        }
        held.functions.push_back({.fn = fn, .type = static_cast<FunctionType>(type), .vm_id = vm});
    }
    if (auto ok = check_held_functions(held, from_fn); !ok) {
        return std::unexpected(ok.error());
    }
    return held;
}

auto page_held_functions(std::span<const HeldFunction> held, FunctionNumber from_fn)
    -> HeldFunctions {
    HeldFunctions page;
    for (const auto& f : held) {
        if (f.fn < from_fn) {
            continue;
        }
        if (page.functions.size() == max_held_functions) {
            page.more = true;
            break;
        }
        page.functions.push_back(f);
    }
    return page;
}

namespace {

auto printable_field(std::string_view f) noexcept -> bool {
    return f.size() <= max_target_access_field &&
           std::ranges::all_of(f, [](char c) { return c >= 0x21 && c <= 0x7E; });
}

// The rules TargetAccess's comment gives, for both ends.
auto check_target_access(const TargetAccess& a) noexcept -> std::expected<void, BodyError> {
    if (!is_target_function(a.fn)) {
        return std::unexpected(BodyError::type_mismatch);
    }
    const auto fields = {a.name, a.user, a.secret, a.peer_user, a.peer_secret};
    if (!std::ranges::all_of(fields, printable_field)) {
        return std::unexpected(BodyError::bad_secret);
    }
    if (a.name.empty() || a.secret.empty()) {
        return std::unexpected(BodyError::bad_secret);
    }
    switch (a.interface) {
        case proto::GuestBlockInterface::nvme_tcp:
            if (!a.user.empty() || !a.peer_user.empty()) {
                return std::unexpected(BodyError::bad_secret);
            }
            return {};
        case proto::GuestBlockInterface::iscsi:
            if (a.user.empty() || a.peer_user.empty() != a.peer_secret.empty()) {
                return std::unexpected(BodyError::bad_secret);
            }
            return {};
        default:
            return std::unexpected(BodyError::unknown_enum);
    }
}

}  // namespace

auto encode_target_access(const TargetAccess& a)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_target_access(a); !ok) {
        return std::unexpected(ok.error());
    }
    const auto fields = {a.name, a.user, a.secret, a.peer_user, a.peer_secret};
    std::vector<std::byte> out;
    out.reserve(target_access_head_size + a.name.size() + a.user.size() + a.secret.size() +
                a.peer_user.size() + a.peer_secret.size());
    wire::Writer w{out};
    w.le16(a.fn);
    w.u8(std::to_underlying(a.interface));
    w.u8(zero8);
    for (const auto f : fields) {
        w.u8(static_cast<std::uint8_t>(f.size()));
    }
    w.u8(zero8);
    w.le16(zero16);
    w.le32(zero32);
    for (const auto f : fields) {
        w.bytes(std::as_bytes(std::span{f}));
    }
    return out;
}

auto decode_target_access(std::span<const std::byte> body) noexcept
    -> std::expected<TargetAccess, BodyError> {
    if (body.size() < target_access_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    TargetAccess a;
    a.fn = r.le16().value_or(0);
    const auto interface = r.u8().value_or(0);
    const auto reserved8 = r.u8().value_or(1);
    std::array<std::size_t, 5> lens{};
    for (auto& l : lens) {
        l = r.u8().value_or(0);
    }
    if (reserved8 != 0 || r.u8().value_or(1) != 0 || r.le16().value_or(1) != 0 ||
        r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    std::size_t total = 0;
    for (const auto l : lens) {
        total += l;
    }
    if (r.remaining() < total) {
        return std::unexpected(BodyError::truncated);
    }
    if (r.remaining() > total) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    std::array<std::string_view, 5> fields{};
    for (std::size_t i = 0; i < lens.size(); ++i) {
        const auto b = r.bytes(lens[i]).value_or(std::span<const std::byte>{});
        fields[i] = std::string_view{reinterpret_cast<const char*>(b.data()), b.size()};
    }
    a.interface = static_cast<proto::GuestBlockInterface>(interface);
    a.name = fields[0];
    a.user = fields[1];
    a.secret = fields[2];
    a.peer_user = fields[3];
    a.peer_secret = fields[4];
    if (auto ok = check_target_access(a); !ok) {
        return std::unexpected(ok.error());
    }
    return a;
}

auto encode_storage_login(const StorageLogin& l)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (l.volume_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    std::vector<std::byte> out;
    out.reserve(storage_login_head_size);
    wire::Writer w{out};
    w.le16(l.fn);
    w.le16(zero16);
    w.le32(zero32);
    w.le64(l.volume_id);
    if (l.access) {
        auto body = encode_target_access(*l.access);
        if (!body) {
            return std::unexpected(body.error());
        }
        out.insert(out.end(), body->begin(), body->end());
        std::ranges::fill(*body, std::byte{0});
    }
    return out;
}

auto decode_storage_login(std::span<const std::byte> body) noexcept
    -> std::expected<StorageLogin, BodyError> {
    if (body.size() < storage_login_head_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    StorageLogin l;
    l.fn = r.le16().value_or(0);
    if (r.le16().value_or(1) != 0 || r.le32().value_or(1) != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    l.volume_id = r.le64().value_or(0);
    if (l.volume_id == 0) {
        return std::unexpected(BodyError::zero_id);
    }
    if (body.size() > storage_login_head_size) {
        auto access = decode_target_access(body.subspan(storage_login_head_size));
        if (!access) {
            return std::unexpected(access.error());
        }
        l.access = *access;
    }
    return l;
}

auto encode_sanitize_request(SanitizeOp op) -> std::vector<std::byte> {
    std::vector<std::byte> out(sanitize_request_size);
    out[0] = static_cast<std::byte>(op);
    return out;
}

auto decode_sanitize_request(std::span<const std::byte> body)
    -> std::expected<SanitizeOp, BodyError> {
    if (body.size() < sanitize_request_size) {
        return std::unexpected(BodyError::truncated);
    }
    if (body.size() > sanitize_request_size) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    if (std::ranges::any_of(body.subspan(1), [](std::byte b) { return b != std::byte{0}; })) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    const auto op = static_cast<SanitizeOp>(body[0]);
    if (op != SanitizeOp::start && op != SanitizeOp::query) {
        return std::unexpected(BodyError::unknown_enum);
    }
    return op;
}

auto encode_sanitize_status(const SanitizeStatus& status)
    -> std::expected<std::vector<std::byte>, BodyError> {
    if (auto ok = check_sanitize_status(status); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(sanitize_fixed_size + (status.drives.size() * sanitize_drive_size));
    wire::Writer w{out};
    w.u8(static_cast<std::uint8_t>(status.state));
    w.u8(0);
    w.le16(static_cast<std::uint16_t>(status.drives.size()));
    w.le16(0);
    for (const auto& d : status.drives) {
        write_text(w, d.serial);
        w.u8(static_cast<std::uint8_t>(d.result));
        w.bytes(std::array<std::byte, 7>{});
    }
    return out;
}

auto decode_sanitize_status(std::span<const std::byte> body)
    -> std::expected<SanitizeStatus, BodyError> {
    if (body.size() < sanitize_fixed_size) {
        return std::unexpected(BodyError::truncated);
    }
    wire::Reader r{body};
    SanitizeStatus st;
    st.state = static_cast<SanitizeState>(r.u8().value_or(0));
    const auto reserved1 = r.u8().value_or(0);
    const auto count = r.le16().value_or(0);
    const auto reserved2 = r.le16().value_or(0);
    if (reserved1 != 0 || reserved2 != 0) {
        return std::unexpected(BodyError::reserved_not_zero);
    }
    if (count > max_role_drives) {
        return std::unexpected(BodyError::too_many_entries);
    }
    const auto want = sanitize_fixed_size + (std::size_t{count} * sanitize_drive_size);
    if (body.size() < want) {
        return std::unexpected(BodyError::truncated);
    }
    if (body.size() > want) {
        return std::unexpected(BodyError::trailing_bytes);
    }
    st.drives.resize(count);
    for (auto& d : st.drives) {
        d.serial = read_text(r);
        d.result = static_cast<proto::SanitizeResult>(r.u8().value_or(0));
        const auto pad = r.bytes(7).value_or(std::span<const std::byte>{});
        if (std::ranges::any_of(pad, [](std::byte b) { return b != std::byte{0}; })) {
            return std::unexpected(BodyError::reserved_not_zero);
        }
    }
    if (auto ok = check_sanitize_status(st); !ok) {
        return std::unexpected(ok.error());
    }
    return st;
}

}  // namespace ak::helm::oar
