// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-control-plane/ Requirements 5 and 7: OarLink message
// bodies (helm/oar_protocol.hpp), strict both ways.

#define BOOST_TEST_MODULE oar_protocol_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "helm/oar_protocol.hpp"
#include "proto/group_policy.hpp"
#include "proto/instance_metadata.hpp"
#include "proto/link.hpp"
#include "proto/map_update.hpp"
#include "proto/replica_config.hpp"
#include "proto/report.hpp"
#include "proto/volume_op.hpp"
#include "proto/vpc_config.hpp"
#include "proto/tunnel_peers.hpp"
#include "proto/vpc_stream.hpp"
#include "proto/vtep_credential.hpp"
#include "test_support.hpp"

namespace oar = ak::helm::oar;
using ak::helm::CleaningAction;
using ak::helm::FunctionType;
using ak::test::bytes_of;
using ak::test::unit_timeout_seconds;
using oar::BodyError;
using oar::Status;

namespace {

constexpr oar::FunctionNumber sample_fn = 0x0102;
constexpr ak::helm::VmId sample_vm = 0x1122'3344'5566'7788;
constexpr oar::NicId sample_nic = 0x0A0B'0C0D'0E0F'1011;
constexpr std::uint32_t sample_vni = 0x00AB'CDEF;
constexpr ak::helm::VolumeId sample_volume = 0x99;
constexpr oar::Mac local_mac{std::byte{0x02}, std::byte{0x00}, std::byte{0x5E},
                             std::byte{0x10}, std::byte{0x20}, std::byte{0x30}};
constexpr oar::Mac global_mac{std::byte{0x00}, std::byte{0x11}, std::byte{0x22},
                              std::byte{0x33}, std::byte{0x44}, std::byte{0x55}};
constexpr oar::Mac multicast_mac{std::byte{0x03}, std::byte{0x00}, std::byte{0x00},
                                 std::byte{0x00}, std::byte{0x00}, std::byte{0x01}};
constexpr std::uint32_t wide_vni = 0x0100'0000;
constexpr std::size_t nic_body_size = oar::prepare_head_size + oar::nic_config_size;
constexpr std::size_t blk_body_size = oar::prepare_head_size + oar::blk_config_size;
constexpr std::size_t type_offset = 2;
constexpr std::size_t reserved8_offset = 3;
constexpr std::size_t reserved32_offset = 4;
constexpr std::size_t nic_reserved_offset = nic_body_size - 1;
constexpr std::uint8_t bad_type = 9;
constexpr std::uint8_t bad_action = 4;
constexpr std::uint8_t bad_status = 7;
constexpr std::uint8_t key_fill = 0xA5;
constexpr std::uint32_t small_total = 100;
constexpr std::uint32_t mid_offset = 40;
constexpr std::size_t fn_count = 3;
constexpr std::uint64_t sample_sectors = 0x20'0000;  // 1 GiB
constexpr std::size_t wrapped_size = 95;             // helm's format-1 volume blob
constexpr std::uint8_t wrapped_fill = 0x3C;
constexpr std::size_t key_len_offset = 28;
constexpr std::size_t create_reserved_offset = 30;
constexpr std::size_t block_size_offset = 24;
constexpr std::size_t rewrap_key_len_offset = 16;
constexpr std::size_t rewrap_reserved_offset = 20;

auto nic_request() -> oar::PrepareFunction {
    return {.fn = sample_fn,
            .type = FunctionType::nic_vf,
            .vm_id = sample_vm,
            .config = oar::NicConfig{.nic_id = sample_nic, .vni = sample_vni, .mac = local_mac}};
}

auto net_inventory() -> oar::Inventory {
    oar::Inventory inv{.role = oar::Role::net, .vtep = {}, .functions = {}};
    inv.vtep.back() = std::byte{1};
    for (std::size_t i = 0; i < fn_count; ++i) {
        inv.functions.push_back(
            {.fn = static_cast<oar::FunctionNumber>(i * 2), .type = FunctionType::nic_vf});
    }
    return inv;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(oar_protocol, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(map_frame_limit_matches_proto) {
    BOOST_TEST(oar::max_map_frame == ak::proto::max_map_update_size);
    BOOST_TEST(oar::max_tunnel_peers_frame == ak::proto::max_tunnel_peers_size);
    BOOST_TEST(oar::vtep_credential_frame == ak::proto::vtep_credential_size);
    BOOST_TEST(oar::frame_notice_body == ak::proto::frame_notice_size);
    BOOST_TEST(oar::min_vpc_stream_frame == ak::proto::min_vpc_stream_size);
    BOOST_TEST(oar::max_vpc_stream_frame == ak::proto::max_vpc_stream_size);
    BOOST_TEST(oar::max_credential_revocations_frame == ak::proto::max_credential_revocations_size);
    BOOST_TEST(oar::max_map_chunk + oar::map_chunk_head_size + ak::helm::mctp::vendor_header_size ==
               ak::helm::mctp::max_message_size);
}

BOOST_AUTO_TEST_CASE(prepare_nic_layout_and_round_trip) {
    auto body = oar::encode_prepare_function(nic_request());
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == nic_body_size);
    // fn LE, type, then vm_id LE at 8.
    BOOST_TEST(std::to_integer<int>((*body)[0]) == 0x02);
    BOOST_TEST(std::to_integer<int>((*body)[1]) == 0x01);
    BOOST_TEST(std::to_integer<int>((*body)[type_offset]) == 1);
    BOOST_TEST(std::to_integer<int>((*body)[8]) == 0x88);
    auto back = oar::decode_prepare_function(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == nic_request()));
}

BOOST_AUTO_TEST_CASE(prepare_blk_and_gpu_round_trip) {
    const oar::PrepareFunction blk{.fn = 1,
                                   .type = FunctionType::blk_fn,
                                   .vm_id = sample_vm,
                                   .config = oar::BlkConfig{.volume_id = sample_volume}};
    auto body = oar::encode_prepare_function(blk);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == blk_body_size);
    BOOST_TEST((oar::decode_prepare_function(*body).value() == blk));

    // A network volume's attachment (block-volume-service task 12).
    auto net = blk;
    net.config = oar::BlkConfig{.volume_id = sample_volume, .attachment_id = 77, .generation = 3};
    body = oar::encode_prepare_function(net);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == blk_body_size);
    BOOST_TEST((oar::decode_prepare_function(*body).value() == net));
    BOOST_TEST(std::get<oar::BlkConfig>(net.config).network());
    // Attachment and generation come together, and the tail is reserved.
    auto tail = *body;
    tail.back() = std::byte{1};
    BOOST_TEST((oar::decode_prepare_function(tail).error() == BodyError::reserved_not_zero));
    for (const auto& half : {oar::BlkConfig{.volume_id = sample_volume, .attachment_id = 77},
                             oar::BlkConfig{.volume_id = sample_volume, .generation = 3}}) {
        net.config = half;
        BOOST_TEST((oar::encode_prepare_function(net).error() == BodyError::zero_id));
    }

    const oar::PrepareFunction gpu{
        .fn = 1, .type = FunctionType::gpu_vf, .vm_id = sample_vm, .config = std::monostate{}};
    body = oar::encode_prepare_function(gpu);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::prepare_head_size);
    BOOST_TEST((oar::decode_prepare_function(*body).value() == gpu));
}

BOOST_AUTO_TEST_CASE(prepare_encode_rejects_invalid) {
    auto p = nic_request();
    p.vm_id = 0;
    BOOST_TEST((oar::encode_prepare_function(p).error() == BodyError::zero_id));
    p = nic_request();
    p.config = oar::BlkConfig{.volume_id = sample_volume};
    BOOST_TEST((oar::encode_prepare_function(p).error() == BodyError::type_mismatch));
    p = nic_request();
    std::get<oar::NicConfig>(p.config).nic_id = 0;
    BOOST_TEST((oar::encode_prepare_function(p).error() == BodyError::zero_id));
    for (const std::uint32_t vni : {std::uint32_t{0}, wide_vni}) {
        p = nic_request();
        std::get<oar::NicConfig>(p.config).vni = vni;
        BOOST_TEST((oar::encode_prepare_function(p).error() == BodyError::bad_vni));
    }
    for (const auto& mac : {global_mac, multicast_mac}) {
        p = nic_request();
        std::get<oar::NicConfig>(p.config).mac = mac;
        BOOST_TEST((oar::encode_prepare_function(p).error() == BodyError::bad_mac));
    }
    const oar::PrepareFunction blk{.fn = 1,
                                   .type = FunctionType::blk_fn,
                                   .vm_id = sample_vm,
                                   .config = oar::BlkConfig{.volume_id = 0}};
    BOOST_TEST((oar::encode_prepare_function(blk).error() == BodyError::zero_id));
}

BOOST_AUTO_TEST_CASE(prepare_decode_rejects_malformed) {
    const auto good = oar::encode_prepare_function(nic_request()).value();

    auto b = good;
    b.pop_back();
    BOOST_TEST((oar::decode_prepare_function(b).error() == BodyError::truncated));
    b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_prepare_function(b).error() == BodyError::trailing_bytes));
    BOOST_TEST(
        (oar::decode_prepare_function(std::span{good}.first(oar::prepare_head_size - 1)).error() ==
         BodyError::truncated));

    for (const std::size_t off : {reserved8_offset, reserved32_offset, nic_reserved_offset}) {
        b = good;
        b[off] = std::byte{1};
        BOOST_TEST((oar::decode_prepare_function(b).error() == BodyError::reserved_not_zero));
    }
    b = good;
    b[type_offset] = std::byte{bad_type};
    BOOST_TEST((oar::decode_prepare_function(b).error() == BodyError::unknown_enum));
    // A blk type over a NIC-sized body has the wrong length for its type.
    b = good;
    b[type_offset] = std::byte{static_cast<std::uint8_t>(FunctionType::blk_fn)};
    BOOST_TEST((oar::decode_prepare_function(b).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(clean_function_round_trip_and_rejects) {
    const oar::CleanFunction c{.fn = sample_fn, .action = CleaningAction::drop_volume_key};
    auto body = oar::encode_clean_function(c);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::clean_function_size);
    BOOST_TEST((oar::decode_clean_function(*body).value() == c));

    BOOST_TEST((oar::decode_clean_function(bytes_of(0, 0, bad_action, 0)).error() ==
                BodyError::unknown_enum));
    BOOST_TEST(
        (oar::decode_clean_function(bytes_of(0, 0, 0, 1)).error() == BodyError::reserved_not_zero));
    BOOST_TEST((oar::decode_clean_function(bytes_of(0, 0, 0)).error() == BodyError::truncated));
    BOOST_TEST(
        (oar::encode_clean_function({.fn = 0, .action = static_cast<CleaningAction>(bad_action)})
             .error() == BodyError::unknown_enum));
}

BOOST_AUTO_TEST_CASE(deliver_key_round_trip_views_key) {
    std::array<std::byte, ak::helm::volume_key_size> key{};
    key.fill(std::byte{key_fill});
    auto body = oar::encode_deliver_key(
        {.fn = sample_fn, .volume_id = sample_volume, .key = key, .image_key = std::nullopt});
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::deliver_key_size);
    BOOST_TEST(body->capacity() == oar::deliver_key_size);  // no reallocation copies
    auto back = oar::decode_deliver_key(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->fn == sample_fn);
    BOOST_TEST(back->volume_id == sample_volume);
    BOOST_TEST(std::ranges::equal(back->key, key));
    BOOST_TEST(back->key.data() == body->data() + (oar::deliver_key_size - key.size()));

    BOOST_TEST(
        (oar::encode_deliver_key({.fn = 0, .volume_id = 0, .key = key, .image_key = std::nullopt})
             .error() == BodyError::zero_id));
    auto b = *body;
    b[2] = std::byte{1};
    BOOST_TEST((oar::decode_deliver_key(b).error() == BodyError::reserved_not_zero));
    b.pop_back();
    BOOST_TEST((oar::decode_deliver_key(b).error() == BodyError::truncated));
    BOOST_TEST(!back->image_key.has_value());
}

// oar-blk task 15: an encrypted image volume's K_img rides along.
BOOST_AUTO_TEST_CASE(deliver_key_carries_an_image_key) {
    std::array<std::byte, ak::helm::volume_key_size> key{};
    std::array<std::byte, ak::helm::volume_key_size> image_key{};
    key.fill(std::byte{key_fill});
    image_key.fill(std::byte{0x3C});
    auto body = oar::encode_deliver_key(
        {.fn = sample_fn, .volume_id = sample_volume, .key = key, .image_key = image_key});
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::deliver_keys_size);
    BOOST_TEST(oar::deliver_keys_size == 144U);
    BOOST_TEST(body->capacity() == oar::deliver_keys_size);
    auto back = oar::decode_deliver_key(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(std::ranges::equal(back->key, key));
    BOOST_REQUIRE(back->image_key.has_value());
    BOOST_TEST(std::ranges::equal(*back->image_key, image_key));
    BOOST_TEST(back->image_key->data() == body->data() + oar::deliver_key_size);
    // Any length between the two shapes, or past the longer, is refused.
    for (const std::size_t n : {oar::deliver_key_size + 1, oar::deliver_keys_size - 1}) {
        BOOST_TEST((oar::decode_deliver_key(std::span{*body}.first(n)).error() ==
                    BodyError::trailing_bytes));
    }
    auto longer = *body;
    longer.push_back(std::byte{0});
    BOOST_TEST((oar::decode_deliver_key(longer).error() == BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(drop_key_round_trip_and_rejects) {
    const oar::DropKey d{.fn = sample_fn, .volume_id = sample_volume};
    auto body = oar::encode_drop_key(d);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST((oar::decode_drop_key(*body).value() == d));
    auto b = *body;
    std::ranges::fill(std::span{b}.subspan(8), std::byte{0});
    BOOST_TEST((oar::decode_drop_key(b).error() == BodyError::zero_id));
    b = *body;
    b[7] = std::byte{1};
    BOOST_TEST((oar::decode_drop_key(b).error() == BodyError::reserved_not_zero));
    b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_drop_key(b).error() == BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(create_volume_layout_and_round_trip) {
    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    const oar::CreateVolume c{.volume_id = sample_volume,
                              .owner_vm = sample_vm,
                              .capacity_sectors = sample_sectors,
                              .block_size = oar::sector_size,
                              .wrapped_key = wrapped};
    auto body = oar::encode_create_volume(c);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::create_volume_head_size + wrapped_size);
    BOOST_TEST(std::to_integer<std::size_t>((*body)[key_len_offset]) == wrapped_size);
    auto back = oar::decode_create_volume(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->volume_id == sample_volume);
    BOOST_TEST(back->owner_vm == sample_vm);
    BOOST_TEST(back->capacity_sectors == sample_sectors);
    BOOST_TEST(back->block_size == oar::sector_size);
    BOOST_TEST(std::ranges::equal(back->wrapped_key, wrapped));
    BOOST_TEST(back->wrapped_key.data() == body->data() + oar::create_volume_head_size);

    auto b = *body;
    // Offset 30 is the image store: set, the next 32 bytes are an image name
    // and the key that follows is too short for its length.
    b[create_reserved_offset] = std::byte{1};
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::bad_key_length));
    b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::bad_key_length));
    b = *body;
    b.resize(oar::create_volume_head_size - 1);
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::truncated));
    b = *body;
    b[block_size_offset + 1] = std::byte{0x04};  // 1024 + 0 = not 512/4096
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::bad_geometry));
}

BOOST_AUTO_TEST_CASE(create_volume_rules) {
    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    const std::vector<std::byte> too_long(oar::max_wrapped_volume_key + 1, std::byte{1});
    const oar::CreateVolume good{.volume_id = sample_volume,
                                 .owner_vm = sample_vm,
                                 .capacity_sectors = sample_sectors,
                                 .block_size = 4096,
                                 .wrapped_key = wrapped};
    BOOST_TEST(oar::encode_create_volume(good).has_value());
    auto c = good;
    c.owner_vm = 0;
    BOOST_TEST((oar::encode_create_volume(c).error() == BodyError::zero_id));
    c = good;
    c.capacity_sectors = 0;
    BOOST_TEST((oar::encode_create_volume(c).error() == BodyError::bad_geometry));
    c = good;
    c.capacity_sectors = sample_sectors + 1;  // not whole 4 KiB blocks
    BOOST_TEST((oar::encode_create_volume(c).error() == BodyError::bad_geometry));
    c = good;
    c.capacity_sectors = oar::max_capacity_sectors + 8;
    BOOST_TEST((oar::encode_create_volume(c).error() == BodyError::bad_geometry));
    c = good;
    c.wrapped_key = {};
    BOOST_TEST((oar::encode_create_volume(c).error() == BodyError::bad_key_length));
    c.wrapped_key = too_long;
    BOOST_TEST((oar::encode_create_volume(c).error() == BodyError::bad_key_length));
}

BOOST_AUTO_TEST_CASE(create_image_volume_layout_and_rules) {
    oar::ImageName name{};
    for (std::size_t i = 0; i < name.size(); ++i) {
        name[i] = static_cast<std::byte>(0xA0 + i);
    }
    // A plain image: no key, the name right after the head.
    const oar::CreateVolume c{.volume_id = sample_volume,
                              .owner_vm = sample_vm,
                              .capacity_sectors = sample_sectors,
                              .block_size = oar::sector_size,
                              .wrapped_key = {},
                              .image_store = 3,
                              .image_name = name};
    auto body = oar::encode_create_volume(c);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::create_volume_head_size + oar::image_name_size);
    BOOST_TEST(std::to_integer<int>((*body)[create_reserved_offset]) == 3);
    BOOST_TEST(std::to_integer<int>((*body)[key_len_offset]) == 0);
    BOOST_TEST(std::ranges::equal(std::span{*body}.subspan(oar::create_volume_head_size), name));
    auto back = oar::decode_create_volume(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->image_store == 3);
    BOOST_TEST((back->image_name == name));
    BOOST_TEST(back->wrapped_key.empty());

    // An encrypted image's volume carries its wrapped image key after the name.
    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    auto e = c;
    e.wrapped_key = wrapped;
    body = oar::encode_create_volume(e);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::create_volume_head_size + oar::image_name_size + wrapped_size);
    back = oar::decode_create_volume(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(std::ranges::equal(back->wrapped_key, wrapped));
    BOOST_TEST((back->image_name == name));

    auto b = oar::encode_create_volume(c).value();
    b.push_back(std::byte{0});  // nothing may follow a plain image's name
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::bad_key_length));
    b = oar::encode_create_volume(c).value();
    b.pop_back();
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::truncated));
    b = oar::encode_create_volume(c).value();
    std::ranges::fill(std::span{b}.subspan(oar::create_volume_head_size), std::byte{0});
    BOOST_TEST((oar::decode_create_volume(b).error() == BodyError::bad_image));

    auto bad = c;
    bad.image_name = {};
    BOOST_TEST((oar::encode_create_volume(bad).error() == BodyError::bad_image));
    bad = c;
    bad.image_store = 0;  // a disk volume names no image
    BOOST_TEST((oar::encode_create_volume(bad).error() == BodyError::bad_image));
}

BOOST_AUTO_TEST_CASE(delete_and_rewrap_volume) {
    const oar::DeleteVolume d{.volume_id = sample_volume};
    auto body = oar::encode_delete_volume(d);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::delete_volume_size);
    BOOST_TEST((oar::decode_delete_volume(*body).value() == d));
    BOOST_TEST((oar::encode_delete_volume({.volume_id = 0}).error() == BodyError::zero_id));
    BOOST_TEST((oar::decode_delete_volume(bytes_of(0, 0, 0, 0, 0, 0, 0, 0)).error() ==
                BodyError::zero_id));
    auto b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_delete_volume(b).error() == BodyError::trailing_bytes));

    const std::vector<std::byte> wrapped(wrapped_size, std::byte{wrapped_fill});
    auto rw = oar::encode_rewrap_volume(
        {.volume_id = sample_volume, .owner_vm = sample_vm, .wrapped_key = wrapped});
    BOOST_REQUIRE(rw.has_value());
    BOOST_TEST(rw->size() == oar::rewrap_volume_head_size + wrapped_size);
    BOOST_TEST(std::to_integer<std::size_t>((*rw)[rewrap_key_len_offset]) == wrapped_size);
    auto back = oar::decode_rewrap_volume(*rw);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->volume_id == sample_volume);
    BOOST_TEST(back->owner_vm == sample_vm);
    BOOST_TEST(std::ranges::equal(back->wrapped_key, wrapped));
    b = *rw;
    b[rewrap_reserved_offset] = std::byte{1};
    BOOST_TEST((oar::decode_rewrap_volume(b).error() == BodyError::reserved_not_zero));
    b = *rw;
    b.pop_back();
    BOOST_TEST((oar::decode_rewrap_volume(b).error() == BodyError::bad_key_length));
    BOOST_TEST((oar::encode_rewrap_volume(
                    {.volume_id = sample_volume, .owner_vm = 0, .wrapped_key = wrapped})
                    .error() == BodyError::zero_id));
}

BOOST_AUTO_TEST_CASE(tunnel_keys_round_trip_and_rejects) {
    std::array<std::byte, oar::tunnel_key_size> priv{};
    priv.fill(std::byte{key_fill});
    auto body = oar::encode_set_tunnel_key({.private_key = priv});
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::set_tunnel_key_size);
    BOOST_TEST(body->capacity() == oar::set_tunnel_key_size);  // no stray copies
    auto key = oar::decode_set_tunnel_key(*body);
    BOOST_REQUIRE(key.has_value());
    BOOST_TEST(key->private_key.data() == body->data());  // a view, not a copy
    const std::array<std::byte, oar::tunnel_key_size> zero{};
    BOOST_TEST((oar::encode_set_tunnel_key({.private_key = zero}).error() == BodyError::zero_key));
    BOOST_TEST((oar::decode_set_tunnel_key(zero).error() == BodyError::zero_key));
    auto b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_set_tunnel_key(b).error() == BodyError::trailing_bytes));
    BOOST_TEST(key->grace_seconds == 0U);

    // A rotation (fleet-scale-networking Requirement 1.3): key, grace, reserved.
    auto rot = oar::encode_set_tunnel_key({.private_key = priv, .grace_seconds = 600});
    BOOST_REQUIRE(rot.has_value());
    BOOST_TEST(rot->size() == oar::rotate_tunnel_key_size);
    BOOST_TEST(rot->capacity() == oar::rotate_tunnel_key_size);
    BOOST_TEST(((*rot)[32] == std::byte{0x58} && (*rot)[33] == std::byte{0x02}));
    auto rkey = oar::decode_set_tunnel_key(*rot);
    BOOST_REQUIRE(rkey.has_value());
    BOOST_TEST(rkey->grace_seconds == 600U);
    BOOST_TEST(rkey->private_key.data() == rot->data());
    auto rb = *rot;
    rb[36] = std::byte{1};
    BOOST_TEST((oar::decode_set_tunnel_key(rb).error() == BodyError::reserved_not_zero));
    rb = *rot;
    std::fill(rb.begin() + 32, rb.begin() + 36, std::byte{0});
    BOOST_TEST((oar::decode_set_tunnel_key(rb).error() == BodyError::unknown_enum));
    for (const std::size_t n : {33U, 39U, 41U}) {
        std::vector<std::byte> odd(n, std::byte{key_fill});
        BOOST_TEST(!oar::decode_set_tunnel_key(odd).has_value());
    }

    oar::Vtep vtep{};
    vtep[0] = std::byte{0xfd};
    vtep.back() = std::byte{2};
    std::array<std::byte, oar::tunnel_key_size> pub{};
    pub.fill(std::byte{0x42});
    std::array<std::byte, oar::tunnel_key_size> psk{};  // none
    auto peer = oar::encode_set_tunnel_peer({.vtep = vtep, .public_key = pub, .psk = psk});
    BOOST_REQUIRE(peer.has_value());
    BOOST_TEST(peer->size() == oar::set_tunnel_peer_size);
    BOOST_TEST(peer->capacity() == oar::set_tunnel_peer_size);
    BOOST_TEST(std::ranges::equal(std::span{*peer}.first(oar::vtep_size), vtep));
    auto back = oar::decode_set_tunnel_peer(*peer);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((back->vtep == vtep));
    BOOST_TEST(std::ranges::equal(back->public_key, pub));
    BOOST_TEST(std::ranges::equal(back->psk, psk));
    BOOST_TEST((oar::encode_set_tunnel_peer({.vtep = {}, .public_key = pub, .psk = psk}).error() ==
                BodyError::bad_vtep));
    BOOST_TEST(
        (oar::encode_set_tunnel_peer({.vtep = vtep, .public_key = zero, .psk = psk}).error() ==
         BodyError::zero_key));
    b = *peer;
    std::ranges::fill(std::span{b}.subspan(oar::vtep_size, oar::tunnel_key_size), std::byte{0});
    BOOST_TEST((oar::decode_set_tunnel_peer(b).error() == BodyError::zero_key));
    b = *peer;
    std::ranges::fill(std::span{b}.first(oar::vtep_size), std::byte{0});
    BOOST_TEST((oar::decode_set_tunnel_peer(b).error() == BodyError::bad_vtep));
    b.pop_back();
    BOOST_TEST((oar::decode_set_tunnel_peer(b).error() == BodyError::truncated));

    auto rm = oar::encode_remove_tunnel_peer({.vtep = vtep});
    BOOST_REQUIRE(rm.has_value());
    BOOST_TEST(
        (oar::decode_remove_tunnel_peer(*rm).value() == oar::RemoveTunnelPeer{.vtep = vtep}));
    BOOST_TEST((oar::encode_remove_tunnel_peer({}).error() == BodyError::bad_vtep));
    BOOST_TEST((oar::decode_remove_tunnel_peer(std::span{zero}.first(oar::vtep_size)).error() ==
                BodyError::bad_vtep));
}

BOOST_AUTO_TEST_CASE(map_chunk_bounds) {
    const std::vector<std::byte> data(mid_offset, std::byte{1});
    auto body = oar::encode_map_chunk({.total = small_total, .offset = 0, .chunk = data});
    BOOST_REQUIRE(body.has_value());
    auto back = oar::decode_map_chunk(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->total == small_total);
    BOOST_TEST(back->offset == 0U);
    BOOST_TEST(std::ranges::equal(back->chunk, data));

    const auto bad = [](std::uint32_t total, std::uint32_t offset, std::size_t len) {
        const std::vector<std::byte> chunk(len, std::byte{0});
        return oar::encode_map_chunk({.total = total, .offset = offset, .chunk = chunk}).error() ==
               BodyError::bad_chunk;
    };
    BOOST_TEST(bad(0, 0, 1));                                                // empty frame
    BOOST_TEST(bad(small_total, 0, 0));                                      // empty chunk
    BOOST_TEST(bad(small_total, small_total, 1));                            // offset past the end
    BOOST_TEST(bad(small_total, small_total - mid_offset + 1, mid_offset));  // overruns total
    BOOST_TEST(bad(oar::max_map_frame + 1, 0, 1));                           // frame too large
    BOOST_TEST(bad(oar::max_map_frame, 0, oar::max_map_chunk + 1));          // chunk too large
    BOOST_TEST(!bad(oar::max_map_frame, 0, oar::max_map_chunk));

    BOOST_TEST(
        (oar::decode_map_chunk(bytes_of(1, 0, 0, 0, 0, 0, 0, 0)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(empty_bodies) {
    BOOST_TEST(oar::decode_empty({}).has_value());
    BOOST_TEST((oar::decode_empty(bytes_of(0)).error() == BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(response_heads) {
    auto ok = oar::encode_response(Status::ok, bytes_of(1, 2));
    BOOST_REQUIRE(ok.has_value());
    BOOST_TEST((*ok == bytes_of(0, 0, 1, 2)));
    auto view = oar::decode_response(*ok);
    BOOST_REQUIRE(view.has_value());
    BOOST_TEST((view->status == Status::ok));
    BOOST_TEST(view->body.size() == 2U);

    auto busy = oar::encode_response(Status::busy);
    BOOST_REQUIRE(busy.has_value());
    BOOST_TEST((oar::decode_response(*busy)->status == Status::busy));

    BOOST_TEST(
        (oar::encode_response(Status::busy, bytes_of(1)).error() == BodyError::status_with_body));
    BOOST_TEST((oar::decode_response(bytes_of(4, 0, 1)).error() == BodyError::status_with_body));
    BOOST_TEST((oar::decode_response(bytes_of(bad_status, 0)).error() == BodyError::unknown_enum));
    BOOST_TEST((oar::decode_response(bytes_of(0, 1)).error() == BodyError::reserved_not_zero));
    BOOST_TEST((oar::decode_response(bytes_of(0)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(inventory_round_trip) {
    const auto inv = net_inventory();
    auto body = oar::encode_inventory(inv);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::inventory_head_size + (fn_count * oar::inventory_entry_size));
    auto back = oar::decode_inventory(*body);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == inv));

    const oar::Inventory empty_blk{.role = oar::Role::blk, .vtep = {}, .functions = {}};
    BOOST_TEST(
        (oar::decode_inventory(oar::encode_inventory(empty_blk).value()).value() == empty_blk));
}

BOOST_AUTO_TEST_CASE(inventory_rules) {
    auto inv = net_inventory();
    inv.vtep = {};
    BOOST_TEST((oar::encode_inventory(inv).error() == BodyError::bad_vtep));
    inv = net_inventory();
    inv.role = oar::Role::blk;
    BOOST_TEST((oar::encode_inventory(inv).error() == BodyError::bad_vtep));
    inv.vtep = {};
    BOOST_TEST((oar::encode_inventory(inv).error() == BodyError::type_mismatch));
    inv = net_inventory();
    inv.functions[1].fn = inv.functions[0].fn;
    BOOST_TEST((oar::encode_inventory(inv).error() == BodyError::not_increasing));
    inv = net_inventory();
    inv.functions.resize(oar::max_inventory_entries + 1);
    BOOST_TEST((oar::encode_inventory(inv).error() == BodyError::too_many_entries));

    const oar::Inventory gpu{.role = oar::Role::gpu,
                             .vtep = {},
                             .functions = {{.fn = 0, .type = FunctionType::gpu_whole},
                                           {.fn = 1, .type = FunctionType::gpu_vf}}};
    BOOST_TEST(oar::encode_inventory(gpu).has_value());

    const auto good = oar::encode_inventory(net_inventory()).value();
    auto b = good;
    b.pop_back();
    BOOST_TEST((oar::decode_inventory(b).error() == BodyError::truncated));
    b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_inventory(b).error() == BodyError::trailing_bytes));
    b = good;
    b[1] = std::byte{1};
    BOOST_TEST((oar::decode_inventory(b).error() == BodyError::reserved_not_zero));
    b = good;
    b[0] = std::byte{0};
    BOOST_TEST((oar::decode_inventory(b).error() == BodyError::unknown_enum));
    b = good;
    b.back() = std::byte{1};  // last entry's reserved byte
    BOOST_TEST((oar::decode_inventory(b).error() == BodyError::reserved_not_zero));
}

BOOST_AUTO_TEST_CASE(health_round_trip_and_rejects) {
    const oar::Health h{.state = oar::HealthState::degraded, .fault_code = 7, .uptime_seconds = 9};
    auto body = oar::encode_health(h);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST((oar::decode_health(*body).value() == h));
    BOOST_TEST(
        (oar::decode_health(bytes_of(3, 0, 0, 0, 0, 0, 0, 0)).error() == BodyError::unknown_enum));
    BOOST_TEST((oar::decode_health(bytes_of(0, 1, 0, 0, 0, 0, 0, 0)).error() ==
                BodyError::reserved_not_zero));
}

namespace {

auto usage(std::uint64_t nic, std::uint64_t attachment, bool detached = false) -> oar::UsageEntry {
    return {.nic_id = nic,
            .vni = 9,
            .detached = detached,
            .attachment = attachment,
            .frames = 1,
            .bytes = 2,
            .replicas_remote = 3,
            .replica_bytes_remote = 4,
            .replicas_local = 5,
            .replica_bytes_local = 6,
            .drop_policy = 7,
            .drop_rate = 8,
            .drop_fanout = 9};
}

}  // namespace

BOOST_AUTO_TEST_CASE(group_mirrors_match_proto) {
    BOOST_TEST(oar::group_policy_frame_size == ak::proto::group_policy_size);
    BOOST_TEST(oar::min_group_policy_v2_frame == ak::proto::min_group_policy_v2_size);
    BOOST_TEST(oar::max_group_policy_frame == ak::proto::max_group_policy_size);
    static_assert(oar::max_group_policy_frame <= oar::max_map_frame);
    BOOST_TEST(oar::usage_entry_size == ak::proto::group_usage_entry_size);
    BOOST_TEST(oar::max_usage_entries == ak::proto::max_group_usage_entries);
    BOOST_TEST(oar::usage_detached == ak::proto::group_usage_detached);
    // A full page fits one message.
    BOOST_TEST(oar::response_head_size + oar::usage_head_size +
                   (oar::max_usage_page * oar::usage_entry_size) <=
               oar::max_body_size);
    // security_usage (vpc-security-groups task 9) likewise.
    BOOST_TEST(oar::security_usage_entry_size == ak::proto::security_usage_entry_size);
    BOOST_TEST(oar::max_usage_entries == ak::proto::max_security_usage_entries);
    BOOST_TEST(oar::response_head_size + oar::usage_head_size +
                   (oar::max_security_usage_page * oar::security_usage_entry_size) <=
               oar::max_body_size);
    BOOST_TEST(oar::response_head_size + oar::usage_head_size +
                   ((oar::max_security_usage_page + 1) * oar::security_usage_entry_size) >
               oar::max_body_size);
}

BOOST_AUTO_TEST_CASE(usage_request) {
    BOOST_TEST(oar::decode_usage_request(oar::encode_usage_request(41).value()).value() == 41);
    BOOST_TEST(
        (oar::decode_usage_request(bytes_of(0, 0, 1, 0)).error() == BodyError::reserved_not_zero));
    BOOST_TEST((oar::decode_usage_request(bytes_of(0, 0)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(vpc_config_mirrors_match_proto) {
    BOOST_TEST(oar::min_vpc_config_frame == ak::proto::min_vpc_config_size);
    BOOST_TEST(oar::max_vpc_config_frame == ak::proto::max_vpc_config_size);
    // Version 2 frames outgrow one message, so they travel in chunks.
    BOOST_TEST(oar::max_vpc_config_frame > oar::max_body_size);
}

BOOST_AUTO_TEST_CASE(hold_mirrors_match_proto) {
    BOOST_TEST(oar::min_replica_config_frame == ak::proto::replica_config_size(1, 0));
    BOOST_TEST(oar::max_replica_config_frame == ak::proto::max_replica_config_size);
    BOOST_TEST(oar::volume_op_frame_size == ak::proto::volume_op_size);
    BOOST_TEST(oar::max_role_report >= ak::proto::max_report_size);
    BOOST_TEST(oar::max_cert_chain == ak::proto::max_cert_chain_size);
    BOOST_TEST(oar::max_csr <= ak::proto::max_csr_size);
    BOOST_TEST(oar::max_replica_config_frame <= oar::max_body_size);
    BOOST_TEST(oar::response_head_size + oar::report_chunk_head_size + oar::max_report_chunk ==
               oar::max_body_size);
}

BOOST_AUTO_TEST_CASE(hold_frames_lease_grant_and_report_request) {
    const std::vector<std::byte> config(oar::min_replica_config_frame + 32, std::byte{4});
    BOOST_TEST(oar::decode_replica_config_frame(oar::encode_replica_config_frame(config).value())
                   .value()
                   .size() == config.size());
    BOOST_TEST(
        (oar::decode_replica_config_frame(std::vector<std::byte>(oar::min_replica_config_frame - 1))
             .error() == BodyError::truncated));
    BOOST_TEST(
        (oar::encode_replica_config_frame(std::vector<std::byte>(oar::max_replica_config_frame + 1))
             .error() == BodyError::trailing_bytes));
    const std::vector<std::byte> op(oar::volume_op_frame_size, std::byte{5});
    BOOST_TEST(
        oar::decode_volume_op_frame(oar::encode_volume_op_frame(op).value()).value().size() ==
        op.size());
    BOOST_TEST(
        (oar::decode_volume_op_frame(std::span{op}.first(10)).error() == BodyError::truncated));

    const oar::LeaseGrant g{.volume_id = 0x0102, .epoch = 7};
    const auto gb = oar::encode_lease_grant(g).value();
    BOOST_TEST((gb == bytes_of(0x02, 0x01, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0)));
    BOOST_TEST((oar::decode_lease_grant(gb).value() == g));
    BOOST_TEST(
        (oar::encode_lease_grant({.volume_id = 0, .epoch = 7}).error() == BodyError::zero_id));
    BOOST_TEST((oar::decode_lease_grant(std::vector<std::byte>(16)).error() == BodyError::zero_id));
    BOOST_TEST((oar::decode_lease_grant(std::span{gb}.first(15)).error() == BodyError::truncated));

    const oar::ReportRequest req{.ack = 9, .offset = 4000};
    const auto rb = oar::encode_report_request(req).value();
    BOOST_TEST(rb.size() == oar::report_request_size);
    BOOST_TEST((oar::decode_report_request(rb).value() == req));
    auto reserved = rb;
    reserved.back() = std::byte{1};
    BOOST_TEST((oar::decode_report_request(reserved).error() == BodyError::reserved_not_zero));
    BOOST_TEST((oar::encode_report_request(
                    {.ack = 0, .offset = static_cast<std::uint32_t>(oar::max_role_report)})
                    .error() == BodyError::bad_chunk));
}

BOOST_AUTO_TEST_CASE(report_chunk_round_trip_and_rules) {
    const std::vector<std::byte> bytes(100, std::byte{6});
    const oar::ReportChunk c{.report_seq = 3, .total = 300, .offset = 200, .chunk = bytes};
    const auto b = oar::encode_report_chunk(c).value();
    BOOST_TEST(b.size() == oar::report_chunk_head_size + bytes.size());
    const auto back = oar::decode_report_chunk(b).value();
    BOOST_TEST(back.report_seq == 3U);
    BOOST_TEST(back.total == 300U);
    BOOST_TEST(back.offset == 200U);
    BOOST_TEST(std::ranges::equal(back.chunk, bytes));
    // Nothing to report: all zero.
    const auto none = oar::encode_report_chunk({}).value();
    BOOST_TEST(none.size() == oar::report_chunk_head_size);
    BOOST_TEST(oar::decode_report_chunk(none).value().total == 0U);
    for (const auto& bad : {
             oar::ReportChunk{.report_seq = 3, .total = 0, .offset = 0, .chunk = {}},
             oar::ReportChunk{.report_seq = 0, .total = 300, .offset = 0, .chunk = bytes},
             oar::ReportChunk{.report_seq = 3, .total = 300, .offset = 250, .chunk = bytes},
             oar::ReportChunk{.report_seq = 3, .total = 300, .offset = 300, .chunk = bytes},
             oar::ReportChunk{.report_seq = 3, .total = 300, .offset = 0, .chunk = {}},
         }) {
        BOOST_TEST(!oar::encode_report_chunk(bad).has_value());
    }
    BOOST_TEST((oar::decode_report_chunk(std::span{b}.first(15)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(cert_answer_round_trip_and_rules) {
    const auto csr = ak::test::bytes_of(0x30, 0x02, 0x05, 0x00);
    auto b = oar::encode_cert_answer({.role = oar::Role::hold, .csr = csr});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == ak::test::bytes_of(4, 0, 4, 0, 0x30, 0x02, 0x05, 0x00)));
    auto back = oar::decode_cert_answer(*b);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((back->role == oar::Role::hold));
    BOOST_TEST(std::ranges::equal(back->csr, csr));

    auto none = oar::encode_cert_answer({.role = oar::Role::blk, .csr = {}});
    BOOST_REQUIRE(none.has_value());
    BOOST_TEST(none->size() == oar::cert_answer_head_size);
    BOOST_TEST(oar::decode_cert_answer(*none).value().csr.empty());

    auto khold = oar::encode_cert_answer({.role = oar::Role::khold, .csr = csr});
    BOOST_REQUIRE(khold.has_value());
    BOOST_TEST((oar::decode_cert_answer(*khold).value().role == oar::Role::khold));
    BOOST_TEST(oar::enrolls(oar::Role::khold));
    BOOST_TEST(!oar::enrolls(oar::Role::gpu));
    BOOST_TEST(!oar::role_serves(oar::Role::khold, FunctionType::blk_fn));
    BOOST_TEST(std::string_view{oar::to_string(oar::Role::khold)} == "khold");
    // A network role enrolls for its bulk channel (fleet-scale-networking
    // task 10); a role with no certificate to ask for does not.
    BOOST_TEST(oar::enrolls(oar::Role::net));
    // So does an edge role (task 19): oar-net in edge mode.
    BOOST_TEST(oar::enrolls(oar::Role::edge));
    auto edge = oar::encode_cert_answer({.role = oar::Role::edge, .csr = csr});
    BOOST_REQUIRE(edge.has_value());
    BOOST_TEST((oar::decode_cert_answer(*edge).value().role == oar::Role::edge));
    auto net = oar::encode_cert_answer({.role = oar::Role::net, .csr = csr});
    BOOST_REQUIRE(net.has_value());
    BOOST_TEST((oar::decode_cert_answer(*net).value().role == oar::Role::net));
    BOOST_TEST((oar::encode_cert_answer({.role = oar::Role::gpu, .csr = csr}).error() ==
                oar::BodyError::unknown_enum));
    const std::vector<std::byte> huge(oar::max_csr + 1);
    BOOST_TEST((oar::encode_cert_answer({.role = oar::Role::blk, .csr = huge}).error() ==
                oar::BodyError::bad_csr));
    BOOST_TEST(
        (oar::decode_cert_answer(std::span{*b}.first(3)).error() == oar::BodyError::truncated));
    BOOST_TEST(
        (oar::decode_cert_answer(std::span{*b}.first(7)).error() == oar::BodyError::truncated));
    auto longer = *b;
    longer.push_back(std::byte{0});
    BOOST_TEST((oar::decode_cert_answer(longer).error() == oar::BodyError::trailing_bytes));
    auto bad = *b;
    bad[1] = std::byte{1};
    BOOST_TEST((oar::decode_cert_answer(bad).error() == oar::BodyError::reserved_not_zero));
    bad = *b;
    bad[0] = std::byte{3};  // gpu
    BOOST_TEST((oar::decode_cert_answer(bad).error() == oar::BodyError::unknown_enum));
    bad = *b;
    bad[2] = std::byte{0xFF};
    bad[3] = std::byte{0xFF};
    BOOST_TEST((oar::decode_cert_answer(bad).error() == oar::BodyError::bad_csr));
}

BOOST_AUTO_TEST_CASE(eject_round_trip_and_rules) {
    auto b = oar::encode_eject({.fn = 0x0102, .op = oar::EjectOp::cancel});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == ak::test::bytes_of(0x02, 0x01, 2, 0)));
    BOOST_TEST(
        (oar::decode_eject(*b).value() == oar::Eject{.fn = 0x0102, .op = oar::EjectOp::cancel}));
    for (const auto op : {oar::EjectOp::request, oar::EjectOp::query}) {
        auto e = oar::encode_eject({.fn = 3, .op = op});
        BOOST_REQUIRE(e.has_value());
        BOOST_TEST((oar::decode_eject(*e).value().op == op));
    }
    BOOST_TEST((oar::encode_eject({.fn = 1, .op = static_cast<oar::EjectOp>(4)}).error() ==
                oar::BodyError::unknown_enum));
    BOOST_TEST((oar::decode_eject(std::span{*b}.first(3)).error() == oar::BodyError::truncated));
    auto longer = *b;
    longer.push_back(std::byte{0});
    BOOST_TEST((oar::decode_eject(longer).error() == oar::BodyError::trailing_bytes));
    auto bad = *b;
    bad[3] = std::byte{1};
    BOOST_TEST((oar::decode_eject(bad).error() == oar::BodyError::reserved_not_zero));
    for (const auto op : {0, 4}) {
        bad = *b;
        bad[2] = static_cast<std::byte>(op);
        BOOST_TEST((oar::decode_eject(bad).error() == oar::BodyError::unknown_enum));
    }
}

// storage-vm-nvme task 17: who may log in to a target function.
BOOST_AUTO_TEST_CASE(target_access_round_trip_and_rules) {
    using I = ak::proto::GuestBlockInterface;
    const oar::TargetAccess tcp{.fn = oar::target_function_bit | 3,
                                .interface = I::nvme_tcp,
                                .name = "nqn.2014-08.org.nvmexpress:uuid:guest",
                                .secret = "DHHC-1:00:c2VjcmV0:",
                                .peer_secret = "DHHC-1:00:Y3RybA==:"};
    auto b = oar::encode_target_access(tcp);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(b->size() == oar::target_access_head_size + tcp.name.size() + tcp.secret.size() +
                                tcp.peer_secret.size());
    BOOST_TEST((std::vector<std::byte>(b->begin(), b->begin() + 9) ==
                ak::test::bytes_of(0x03, 0x80, 3, 0, tcp.name.size(), 0, tcp.secret.size(), 0,
                                   tcp.peer_secret.size())));
    BOOST_TEST((oar::decode_target_access(*b).value() == tcp));
    BOOST_TEST(oar::is_target_function(tcp.fn));
    BOOST_TEST(oar::target_index(tcp.fn) == 3U);
    BOOST_TEST(!oar::is_target_function(3));

    const oar::TargetAccess iscsi{.fn = oar::target_function_bit,
                                  .interface = I::iscsi,
                                  .name = "iqn.2026-12.org.example:guest",
                                  .user = "guest",
                                  .secret = "0123456789abcdef",
                                  .peer_user = "target",
                                  .peer_secret = "fedcba9876543210"};
    b = oar::encode_target_access(iscsi);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((oar::decode_target_access(*b).value() == iscsi));

    const auto refused = [](oar::TargetAccess a) { return oar::encode_target_access(a).error(); };
    auto a = tcp;
    a.fn = 3;  // an emulated function
    BOOST_TEST((refused(a) == oar::BodyError::type_mismatch));
    a = tcp;
    a.interface = I::nvme;
    BOOST_TEST((refused(a) == oar::BodyError::unknown_enum));
    a = tcp;
    a.user = "guest";  // NVMe/TCP has no users
    BOOST_TEST((refused(a) == oar::BodyError::bad_secret));
    a = tcp;
    a.secret = "";
    BOOST_TEST((refused(a) == oar::BodyError::bad_secret));
    a = tcp;
    a.name = "with space";
    BOOST_TEST((refused(a) == oar::BodyError::bad_secret));
    const std::string long_name(256, 'a');
    a = tcp;
    a.name = long_name;
    BOOST_TEST((refused(a) == oar::BodyError::bad_secret));
    a = iscsi;
    a.user = "";
    BOOST_TEST((refused(a) == oar::BodyError::bad_secret));
    a = iscsi;
    a.peer_secret = "";  // mutual CHAP is both or neither
    BOOST_TEST((refused(a) == oar::BodyError::bad_secret));
    a.peer_user = "";
    BOOST_TEST(oar::encode_target_access(a).has_value());

    b = oar::encode_target_access(tcp);
    BOOST_TEST(
        (oar::decode_target_access(std::span{*b}.first(15)).error() == oar::BodyError::truncated));
    BOOST_TEST((oar::decode_target_access(std::span{*b}.first(b->size() - 1)).error() ==
                oar::BodyError::truncated));
    auto longer = *b;
    longer.push_back(std::byte{'x'});
    BOOST_TEST((oar::decode_target_access(longer).error() == oar::BodyError::trailing_bytes));
    for (const std::size_t at :
         {std::size_t{3}, std::size_t{9}, std::size_t{10}, std::size_t{15}}) {
        auto bad = *b;
        bad[at] = std::byte{1};
        BOOST_TEST((oar::decode_target_access(bad).error() == oar::BodyError::reserved_not_zero),
                   "byte " << at);
    }
}

BOOST_AUTO_TEST_CASE(storage_login_round_trip_and_rules) {
    using I = ak::proto::GuestBlockInterface;
    const oar::TargetAccess iscsi{.fn = oar::target_function_bit | 2,
                                  .interface = I::iscsi,
                                  .name = "iqn.2026-12.org.bit63.kythira:vm-1",
                                  .user = "iqn.2026-12.org.bit63.kythira:vm-1",
                                  .secret = "0123456789abcdef",
                                  .peer_user = "ak-storage-target",
                                  .peer_secret = "fedcba9876543210"};
    const oar::StorageLogin put{.fn = 3, .volume_id = 0x1122334455667788ULL, .access = iscsi};
    auto b = oar::encode_storage_login(put);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((std::vector<std::byte>(b->begin(), b->begin() + 16) ==
                ak::test::bytes_of(3, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                                   0x11)));
    BOOST_TEST((oar::decode_storage_login(*b).value() == put));
    BOOST_TEST((std::vector<std::byte>(b->begin() + 16, b->end()) ==
                oar::encode_target_access(iscsi).value()));

    // No access: a removal, the head alone.
    const oar::StorageLogin gone{.fn = 3, .volume_id = 7};
    const auto g = oar::encode_storage_login(gone).value();
    BOOST_TEST(g.size() == oar::storage_login_head_size);
    BOOST_TEST((oar::decode_storage_login(g).value() == gone));

    BOOST_TEST(
        (oar::encode_storage_login({.fn = 3, .volume_id = 0}).error() == oar::BodyError::zero_id));
    BOOST_TEST(
        (oar::decode_storage_login(std::span{g}.first(15)).error() == oar::BodyError::truncated));
    for (const std::size_t at : {std::size_t{2}, std::size_t{4}, std::size_t{7}}) {
        auto bad = g;
        bad[at] = std::byte{1};
        BOOST_TEST((oar::decode_storage_login(bad).error() == oar::BodyError::reserved_not_zero),
                   "byte " << at);
    }
    // The access part follows target_access's rules.
    auto bad = *b;
    bad.push_back(std::byte{0});
    BOOST_TEST((oar::decode_storage_login(bad).error() == oar::BodyError::trailing_bytes));
    auto wrong = iscsi;
    wrong.user = "";
    BOOST_TEST(!oar::encode_storage_login({.fn = 3, .volume_id = 7, .access = wrong}));
}

BOOST_AUTO_TEST_CASE(storage_access_round_trip_and_rules) {
    auto b = oar::encode_storage_access({.fn = 0x0102, .ports = 0x03});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == ak::test::bytes_of(0x02, 0x01, 3, 0)));
    const auto got = oar::decode_storage_access(*b).value();
    BOOST_TEST((got == oar::StorageAccessRequest{.fn = 0x0102, .ports = 0x03}));
    BOOST_TEST(got.allows(oar::StoragePort::iscsi));
    BOOST_TEST(got.allows(oar::StoragePort::nvme_tcp));
    BOOST_TEST(!oar::decode_storage_access(ak::test::bytes_of(0, 0, 0, 0))
                    .value()
                    .allows(oar::StoragePort::iscsi));
    BOOST_TEST((oar::encode_storage_access({.fn = 1, .ports = 0x04}).error() ==
                oar::BodyError::unknown_enum));
    BOOST_TEST(
        (oar::decode_storage_access(std::span{*b}.first(3)).error() == oar::BodyError::truncated));
    auto longer = *b;
    longer.push_back(std::byte{0});
    BOOST_TEST((oar::decode_storage_access(longer).error() == oar::BodyError::trailing_bytes));
    auto bad = *b;
    bad[3] = std::byte{1};
    BOOST_TEST((oar::decode_storage_access(bad).error() == oar::BodyError::reserved_not_zero));
    bad = *b;
    bad[2] = std::byte{0x80};
    BOOST_TEST((oar::decode_storage_access(bad).error() == oar::BodyError::unknown_enum));

    // Which interfaces need the target.
    using I = ak::proto::GuestBlockInterface;
    BOOST_TEST(oar::storage_port_of(I::iscsi) == std::to_underlying(oar::StoragePort::iscsi));
    BOOST_TEST(oar::storage_port_of(I::nvme_tcp) == std::to_underlying(oar::StoragePort::nvme_tcp));
    BOOST_TEST(oar::storage_port_of(I::virtio_blk) == 0U);
    BOOST_TEST(oar::storage_port_of(I::nvme) == 0U);
}

BOOST_AUTO_TEST_CASE(eject_answer_round_trip_and_rules) {
    for (const auto s :
         {oar::EjectState::none, oar::EjectState::requested, oar::EjectState::released}) {
        auto b = oar::encode_eject_answer(s);
        BOOST_REQUIRE(b.has_value());
        BOOST_TEST(b->size() == oar::eject_answer_size);
        BOOST_TEST((oar::decode_eject_answer(*b).value() == s));
    }
    BOOST_TEST((oar::encode_eject_answer(static_cast<oar::EjectState>(3)).error() ==
                oar::BodyError::unknown_enum));
    BOOST_TEST((oar::decode_eject_answer(ak::test::bytes_of(3, 0)).error() ==
                oar::BodyError::unknown_enum));
    BOOST_TEST((oar::decode_eject_answer(ak::test::bytes_of(2, 1)).error() ==
                oar::BodyError::reserved_not_zero));
    BOOST_TEST(
        (oar::decode_eject_answer(ak::test::bytes_of(2)).error() == oar::BodyError::truncated));
    BOOST_TEST((oar::decode_eject_answer(ak::test::bytes_of(2, 0, 0)).error() ==
                oar::BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(copy_volume_round_trip_and_rules) {
    std::array<std::byte, ak::helm::volume_key_size> lk{};
    std::array<std::byte, ak::helm::volume_key_size> nk{};
    lk.fill(std::byte{0x11});
    nk.fill(std::byte{0x22});
    const oar::CopyVolume query{.op = oar::CopyOp::query,
                                .direction = oar::CopyDirection::to_local,
                                .mib_per_s = 0x01020304,
                                .local_volume_id = 0x0A,
                                .network_volume_id = 0x0B,
                                .attachment_id = 0x0C,
                                .generation = 0x0D,
                                .local_key = std::nullopt,
                                .network_key = std::nullopt};
    auto b = oar::encode_copy_volume(query);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(b->size() == oar::copy_volume_head_size);
    BOOST_TEST((std::vector<std::byte>(b->begin(), b->begin() + 8) ==
                bytes_of(2, 2, 0, 0, 0x04, 0x03, 0x02, 0x01)));
    const auto q = oar::decode_copy_volume(*b);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST((q->op == oar::CopyOp::query));
    BOOST_TEST((q->direction == oar::CopyDirection::to_local));
    BOOST_TEST(q->mib_per_s == 0x01020304U);
    BOOST_TEST(q->local_volume_id == 0x0AU);
    BOOST_TEST(q->network_volume_id == 0x0BU);
    BOOST_TEST(q->attachment_id == 0x0CU);
    BOOST_TEST(q->generation == 0x0DU);
    BOOST_TEST(!q->local_key.has_value());

    // A start carries both keys, local first.
    auto start = query;
    start.op = oar::CopyOp::start;
    start.direction = oar::CopyDirection::to_network;
    start.local_key = std::span<const std::byte, ak::helm::volume_key_size>{lk};
    start.network_key = std::span<const std::byte, ak::helm::volume_key_size>{nk};
    auto sb = oar::encode_copy_volume(start);
    BOOST_REQUIRE(sb.has_value());
    BOOST_TEST(sb->size() == oar::copy_volume_start_size);
    const auto st = oar::decode_copy_volume(*sb);
    BOOST_REQUIRE(st.has_value());
    BOOST_TEST(std::ranges::equal(*st->local_key, lk));
    BOOST_TEST(std::ranges::equal(*st->network_key, nk));

    // Keys exactly on a start; ids, attachment and generation non-zero.
    auto keyless = start;
    keyless.network_key.reset();
    BOOST_TEST((oar::encode_copy_volume(keyless).error() == BodyError::bad_key_length));
    auto keyed = query;
    keyed.local_key = start.local_key;
    keyed.network_key = start.network_key;
    BOOST_TEST((oar::encode_copy_volume(keyed).error() == BodyError::bad_key_length));
    for (int field = 0; field < 4; ++field) {
        auto z = query;
        switch (field) {
            case 0:
                z.local_volume_id = 0;
                break;
            case 1:
                z.network_volume_id = 0;
                break;
            case 2:
                z.attachment_id = 0;
                break;
            default:
                z.generation = 0;
                break;
        }
        BOOST_TEST((oar::encode_copy_volume(z).error() == BodyError::zero_id));
    }
    auto bad_op = query;
    bad_op.op = static_cast<oar::CopyOp>(4);
    BOOST_TEST((oar::encode_copy_volume(bad_op).error() == BodyError::unknown_enum));

    // The decoder holds the wire to the same rules.
    BOOST_TEST((oar::decode_copy_volume(std::span{*b}.first(39)).error() == BodyError::truncated));
    auto longer = *b;
    longer.push_back(std::byte{0});
    BOOST_TEST((oar::decode_copy_volume(longer).error() == BodyError::trailing_bytes));
    for (const std::size_t at : {std::size_t{2}, std::size_t{3}, std::size_t{36}}) {
        auto bad = *b;
        bad[at] = std::byte{1};
        BOOST_TEST((oar::decode_copy_volume(bad).error() == BodyError::reserved_not_zero));
    }
    for (const auto& [at, v] :
         {std::pair{0, 0}, std::pair{0, 4}, std::pair{1, 0}, std::pair{1, 3}}) {
        auto bad = *b;
        bad[static_cast<std::size_t>(at)] = static_cast<std::byte>(v);
        BOOST_TEST((oar::decode_copy_volume(bad).error() == BodyError::unknown_enum));
    }
    auto zero = *b;
    std::fill_n(zero.begin() + 8, 8, std::byte{0});
    BOOST_TEST((oar::decode_copy_volume(zero).error() == BodyError::zero_id));
    auto start_without_op = *sb;
    start_without_op[0] = std::byte{2};  // a query with keys
    BOOST_TEST((oar::decode_copy_volume(start_without_op).error() == BodyError::bad_key_length));
    auto bare_start = *b;
    bare_start[0] = std::byte{1};  // a start without keys
    BOOST_TEST((oar::decode_copy_volume(bare_start).error() == BodyError::bad_key_length));
}

BOOST_AUTO_TEST_CASE(copy_answer_round_trip_and_rules) {
    const oar::CopyAnswer a{.state = oar::CopyVolumeState::copying,
                            .failure = oar::CopyVolumeFailure::none,
                            .total_bytes = 100,
                            .done_bytes = 40,
                            .written_bytes = 30};
    auto b = oar::encode_copy_answer(a);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(b->size() == oar::copy_volume_answer_size);
    BOOST_TEST((oar::decode_copy_answer(*b).value() == a));
    const oar::CopyAnswer f{.state = oar::CopyVolumeState::failed,
                            .failure = oar::CopyVolumeFailure::not_hydrated,
                            .total_bytes = 100,
                            .done_bytes = 0,
                            .written_bytes = 0};
    BOOST_TEST((oar::decode_copy_answer(oar::encode_copy_answer(f).value()).value() == f));
    BOOST_TEST((oar::decode_copy_answer(oar::encode_copy_answer({}).value()).value() ==
                oar::CopyAnswer{}));
    // A failure exactly when failed; progress within the total.
    auto bad = a;
    bad.failure = oar::CopyVolumeFailure::source_io;
    BOOST_TEST((oar::encode_copy_answer(bad).error() == BodyError::unknown_enum));
    bad = f;
    bad.failure = oar::CopyVolumeFailure::none;
    BOOST_TEST((oar::encode_copy_answer(bad).error() == BodyError::unknown_enum));
    bad = a;
    bad.done_bytes = 101;
    BOOST_TEST((oar::encode_copy_answer(bad).error() == BodyError::bad_geometry));
    auto wire = *b;
    wire[1] = std::byte{1};  // a failure on a running copy
    BOOST_TEST((oar::decode_copy_answer(wire).error() == BodyError::unknown_enum));
    wire = *b;
    wire[0] = std::byte{4};
    BOOST_TEST((oar::decode_copy_answer(wire).error() == BodyError::unknown_enum));
    wire = *b;
    wire[5] = std::byte{1};
    BOOST_TEST((oar::decode_copy_answer(wire).error() == BodyError::reserved_not_zero));
    wire = *b;
    wire[24] = std::byte{0xFF};  // written past the total
    BOOST_TEST((oar::decode_copy_answer(wire).error() == BodyError::bad_geometry));
    BOOST_TEST((oar::decode_copy_answer(std::span{*b}.first(31)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(report_queue_serves_and_acknowledges) {
    oar::ReportQueue q{2};
    BOOST_TEST(oar::encode_report_chunk(q.serve({}).value()).has_value());
    BOOST_TEST(q.serve({}).value().total == 0U);
    BOOST_TEST(!q.serve({.ack = 0, .offset = 1}).has_value());  // nothing to continue
    BOOST_TEST(!q.push(0, {std::byte{1}}));
    BOOST_TEST(!q.push(5, {}));
    const std::vector<std::byte> big(oar::max_report_chunk + 10, std::byte{7});
    BOOST_TEST(q.push(5, big));
    BOOST_TEST(q.push(6, {std::byte{8}}));
    BOOST_TEST(q.push(7, {std::byte{9}}));  // the oldest goes
    BOOST_TEST(q.dropped() == 1U);
    BOOST_TEST(q.serve({}).value().report_seq == 6U);
    BOOST_TEST(q.push(8, big));
    // An ack for another report drops nothing.
    BOOST_TEST(q.serve({.ack = 99, .offset = 0}).value().report_seq == 7U);
    auto c = q.serve({.ack = 7, .offset = 0}).value();
    BOOST_TEST(c.report_seq == 8U);
    BOOST_TEST(c.chunk.size() == oar::max_report_chunk);
    c = q.serve({.ack = 7, .offset = static_cast<std::uint32_t>(oar::max_report_chunk)}).value();
    BOOST_TEST(c.chunk.size() == 10U);
    BOOST_TEST(!q.serve({.ack = 7, .offset = static_cast<std::uint32_t>(big.size())}).has_value());
    BOOST_TEST(q.serve({.ack = 8, .offset = 0}).value().total == 0U);
    BOOST_TEST(q.size() == 0U);
}

BOOST_AUTO_TEST_CASE(usage_page_round_trip_and_rules) {
    const oar::UsagePage page{.total = 5, .entries = {usage(1, 1), usage(2, 7, true)}};
    auto body = oar::encode_usage_page(page, 3);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::usage_head_size + (2 * oar::usage_entry_size));
    BOOST_TEST((oar::decode_usage_page(*body, 3).value() == page));
    // The page must fit the cursor it answers.
    BOOST_TEST((oar::decode_usage_page(*body, 4).error() == BodyError::bad_chunk));
    BOOST_TEST((oar::encode_usage_page(page, 4).error() == BodyError::bad_chunk));
    BOOST_TEST(
        (oar::encode_usage_page({.total = 3, .entries = {}}, 0).error() == BodyError::bad_chunk));
    BOOST_TEST(oar::encode_usage_page({.total = 0, .entries = {}}, 0).has_value());

    auto bad = page;
    bad.entries[1].nic_id = 0;
    BOOST_TEST((oar::encode_usage_page(bad, 0).error() == BodyError::zero_id));
    bad = page;
    bad.entries[1].vni = 0;
    BOOST_TEST((oar::encode_usage_page(bad, 0).error() == BodyError::bad_vni));
    bad = page;
    std::swap(bad.entries[0], bad.entries[1]);
    BOOST_TEST((oar::encode_usage_page(bad, 0).error() == BodyError::not_increasing));
    bad = {.total = 100, .entries = std::vector<oar::UsageEntry>(41, usage(1, 1))};
    BOOST_TEST((oar::encode_usage_page(bad, 0).error() == BodyError::too_many_entries));

    auto b = *body;
    b[oar::usage_head_size + oar::usage_entry_size + 12] = std::byte{0x03};  // unknown flag
    BOOST_TEST((oar::decode_usage_page(b, 3).error() == BodyError::reserved_not_zero));
    b = *body;
    b[4] = std::byte{0};  // reserved head
    b[6] = std::byte{1};
    BOOST_TEST((oar::decode_usage_page(b, 3).error() == BodyError::reserved_not_zero));
    b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_usage_page(b, 3).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(pager_pages_one_snapshot) {
    oar::UsagePager pager;
    int calls = 0;
    std::vector<oar::UsageEntry> meters;
    for (std::uint64_t n = 90; n >= 1; --n) {
        meters.push_back(usage(n, 1));
    }
    const auto snap = [&] {
        ++calls;
        return meters;
    };
    BOOST_TEST((pager.page(5, snap).error() == Status::bad_request));  // no snapshot yet
    auto p0 = pager.page(0, snap).value();
    BOOST_TEST(p0.total == 90);
    BOOST_TEST(p0.entries.size() == oar::max_usage_page);
    BOOST_TEST(p0.entries.front().nic_id == 1U);  // sorted
    auto p1 = pager.page(40, snap).value();
    auto p2 = pager.page(80, snap).value();
    BOOST_TEST(p1.entries.front().nic_id == 41U);
    BOOST_TEST(p2.entries.size() == 10U);
    BOOST_TEST(calls == 1);
    // After the last page the snapshot is closed.
    BOOST_TEST((pager.page(80, snap).error() == Status::bad_request));
    // An empty role answers one empty page.
    meters.clear();
    BOOST_TEST(pager.page(0, snap).value().total == 0);
}

BOOST_AUTO_TEST_CASE(pager_carries_unread_final_readings) {
    oar::UsagePager pager;
    std::vector<oar::UsageEntry> meters;
    for (std::uint64_t n = 1; n <= 50; ++n) {
        meters.push_back(usage(n, 1));
    }
    meters.push_back(usage(60, 2, true));
    auto source = meters;
    const auto snap = [&] { return std::exchange(source, {}); };
    BOOST_REQUIRE(pager.page(0, snap).has_value());  // first page only; the read stops
    // The switch forgot the final reading; the pager did not.
    source = {usage(1, 1)};
    auto again = pager.page(0, snap).value();
    BOOST_TEST(again.total == 2);
    BOOST_TEST(again.entries.back().detached);
    BOOST_TEST(again.entries.back().nic_id == 60U);
    // Read to the end: delivered, so the next snapshot drops it.
    source = {usage(1, 1)};
    BOOST_TEST(pager.page(0, snap).value().total == 1);
}

namespace {

auto security_usage(std::uint64_t nic, std::uint64_t attachment, bool detached = false)
    -> oar::SecurityUsageEntry {
    return {.nic_id = nic,
            .vni = 5,
            .detached = detached,
            .attachment = attachment,
            .allowed_out = 1,
            .allowed_in = 2,
            .drop_out_rule = 3,
            .drop_in_rule = 4,
            .drop_no_group = 5,
            .drop_fragment = 6,
            .drop_flow_limit = 7,
            .drop_flow_budget = 8,
            .flows_evicted = 9,
            .flows_in_use = 10};
}

}  // namespace

BOOST_AUTO_TEST_CASE(security_usage_page_round_trip_and_rules) {
    const oar::SecurityUsagePage page{
        .total = 5, .entries = {security_usage(1, 1), security_usage(2, 7, true)}};
    auto body = oar::encode_security_usage_page(page, 3);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::usage_head_size + (2 * oar::security_usage_entry_size));
    BOOST_TEST((oar::decode_security_usage_page(*body, 3).value() == page));
    // flows_in_use, the last field, then its reserved word.
    const std::size_t second = oar::usage_head_size + oar::security_usage_entry_size;
    BOOST_TEST(std::to_integer<int>((*body)[second + 96]) == 10);
    BOOST_TEST((oar::decode_security_usage_page(*body, 4).error() == BodyError::bad_chunk));
    BOOST_TEST((oar::encode_security_usage_page(page, 4).error() == BodyError::bad_chunk));
    BOOST_TEST(oar::encode_security_usage_page({.total = 0, .entries = {}}, 0).has_value());

    auto bad = page;
    bad.entries[1].attachment = 0;
    BOOST_TEST((oar::encode_security_usage_page(bad, 0).error() == BodyError::zero_id));
    bad = page;
    std::swap(bad.entries[0], bad.entries[1]);
    BOOST_TEST((oar::encode_security_usage_page(bad, 0).error() == BodyError::not_increasing));
    bad = {.total = 100,
           .entries = std::vector<oar::SecurityUsageEntry>(oar::max_security_usage_page + 1,
                                                           security_usage(1, 1))};
    BOOST_TEST((oar::encode_security_usage_page(bad, 0).error() == BodyError::too_many_entries));

    for (const std::size_t at : {second + 12, second + 13, second + 100}) {
        auto b = *body;
        b[at] = std::byte{0x02};
        BOOST_TEST((oar::decode_security_usage_page(b, 3).error() == BodyError::reserved_not_zero));
    }
    auto b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_security_usage_page(b, 3).error() == BodyError::truncated));
    b = *body;
    b[2] = std::byte{0xFF};  // count past a page
    BOOST_TEST((oar::decode_security_usage_page(b, 3).error() == BodyError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(security_pager_pages_and_carries_final_readings) {
    oar::SecurityUsagePager pager;
    std::vector<oar::SecurityUsageEntry> meters;
    for (std::uint64_t n = 50; n >= 1; --n) {
        meters.push_back(security_usage(n, 1));
    }
    meters.push_back(security_usage(60, 2, true));
    auto source = meters;
    const auto snap = [&] { return std::exchange(source, {}); };
    auto p0 = pager.page(0, snap).value();
    BOOST_TEST(p0.total == 51);
    BOOST_TEST(p0.entries.size() == oar::max_security_usage_page);
    BOOST_TEST(p0.entries.front().nic_id == 1U);  // sorted
    // The read stops after one page; the final reading survives it.
    source = {security_usage(1, 1)};
    auto again = pager.page(0, snap).value();
    BOOST_TEST(again.total == 2);
    BOOST_TEST(again.entries.back().detached);
    source = {security_usage(1, 1)};
    BOOST_TEST(pager.page(0, snap).value().total == 1);
}

namespace {

auto join(std::uint64_t nic, bool ipv6, std::uint8_t last) -> oar::MembershipEntry {
    oar::MembershipEntry e{.nic_id = nic, .vni = 7, .ipv6 = ipv6, .group = {}};
    e.group[0] = ipv6 ? std::byte{0xFF} : std::byte{239};
    e.group[ipv6 ? 15 : 3] = std::byte{last};
    return e;
}

}  // namespace

BOOST_AUTO_TEST_CASE(membership_mirrors_match_proto) {
    BOOST_TEST(oar::max_group_members_frame == ak::proto::max_group_members_size);
    BOOST_TEST(oar::max_security_policy_frame == ak::proto::max_security_policy_size);
    BOOST_TEST(oar::max_instance_metadata_frame == ak::proto::max_instance_metadata_size);
    BOOST_TEST(oar::max_memberships == ak::proto::max_group_membership_entries);
    BOOST_TEST(oar::membership_entry_size == ak::proto::group_membership_entry_size);
    // A full page fits one message.
    BOOST_TEST(oar::response_head_size + oar::membership_head_size +
                   (oar::max_membership_page * oar::membership_entry_size) <=
               oar::max_body_size);
}

BOOST_AUTO_TEST_CASE(membership_request_round_trip_and_rules) {
    const oar::MembershipRequest first{.cursor = 0, .since = std::nullopt};
    const oar::MembershipRequest again{.cursor = 0, .since = 0};  // generation 0 is a value
    const oar::MembershipRequest next{.cursor = 120, .since = 0xDEAD'BEEF};
    for (const auto& r : {first, again, next}) {
        auto body = oar::encode_membership_request(r);
        BOOST_REQUIRE(body.has_value());
        BOOST_TEST(body->size() == oar::membership_request_size);
        BOOST_TEST((oar::decode_membership_request(*body).value() == r));
    }
    // A generation without the flag, an unknown flag, the wrong length.
    BOOST_TEST((oar::decode_membership_request(bytes_of(0, 0, 0, 0, 1, 0, 0, 0)).error() ==
                BodyError::reserved_not_zero));
    BOOST_TEST((oar::decode_membership_request(bytes_of(0, 0, 3, 0, 0, 0, 0, 0)).error() ==
                BodyError::reserved_not_zero));
    BOOST_TEST(
        (oar::decode_membership_request(bytes_of(0, 0, 1, 0)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(membership_page_round_trip_and_rules) {
    const oar::MembershipPage page{
        .generation = 9,
        .unchanged = false,
        .total = 5,
        .entries = {join(1, false, 1), join(1, true, 1), join(2, false, 1)}};
    auto body = oar::encode_membership_page(page, 2);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::membership_head_size + (3 * oar::membership_entry_size));
    BOOST_TEST((oar::decode_membership_page(*body, 2).value() == page));
    // The page must fit the cursor it answers.
    BOOST_TEST((oar::decode_membership_page(*body, 3).error() == BodyError::bad_chunk));
    BOOST_TEST((oar::encode_membership_page(page, 3).error() == BodyError::bad_chunk));
    BOOST_TEST((oar::encode_membership_page(
                    {.generation = 1, .unchanged = false, .total = 2, .entries = {}}, 0)
                    .error() == BodyError::bad_chunk));

    // Unchanged: cursor 0, nothing listed.
    const oar::MembershipPage same{.generation = 9, .unchanged = true, .total = 0, .entries = {}};
    auto unchanged = oar::encode_membership_page(same, 0);
    BOOST_REQUIRE(unchanged.has_value());
    BOOST_TEST((oar::decode_membership_page(*unchanged, 0).value() == same));
    BOOST_TEST((oar::decode_membership_page(*unchanged, 1).error() == BodyError::bad_chunk));
    auto listed = same;
    listed.total = 1;
    listed.entries = {join(1, false, 1)};
    BOOST_TEST((oar::encode_membership_page(listed, 0).error() == BodyError::bad_chunk));

    auto bad = page;
    bad.entries[0].nic_id = 0;
    BOOST_TEST((oar::encode_membership_page(bad, 0).error() == BodyError::zero_id));
    bad = page;
    bad.entries[0].vni = 0;
    BOOST_TEST((oar::encode_membership_page(bad, 0).error() == BodyError::bad_vni));
    bad = page;
    bad.entries[0].group[4] = std::byte{1};  // an IPv4 group with a tail
    BOOST_TEST((oar::encode_membership_page(bad, 0).error() == BodyError::bad_group));
    bad = page;
    std::swap(bad.entries[0], bad.entries[1]);  // IPv6 before IPv4 for one NIC
    BOOST_TEST((oar::encode_membership_page(bad, 0).error() == BodyError::not_increasing));
    bad = page;
    bad.entries[1] = bad.entries[0];
    BOOST_TEST((oar::encode_membership_page(bad, 0).error() == BodyError::not_increasing));
    bad = {.generation = 1,
           .unchanged = false,
           .total = 200,
           .entries = std::vector<oar::MembershipEntry>(oar::max_membership_page + 1)};
    BOOST_TEST((oar::encode_membership_page(bad, 0).error() == BodyError::too_many_entries));

    const auto entry = [](std::size_t i) {
        return oar::membership_head_size + (i * oar::membership_entry_size);
    };
    auto b = *body;
    b[entry(0) + 12] = std::byte{5};  // family
    BOOST_TEST((oar::decode_membership_page(b, 2).error() == BodyError::bad_group));
    b = *body;
    b[entry(1) + 13] = std::byte{1};  // entry reserved
    BOOST_TEST((oar::decode_membership_page(b, 2).error() == BodyError::reserved_not_zero));
    b = *body;
    b[10] = std::byte{2};  // unknown flag
    BOOST_TEST((oar::decode_membership_page(b, 2).error() == BodyError::reserved_not_zero));
    b = *body;
    b[11] = std::byte{1};  // head reserved
    BOOST_TEST((oar::decode_membership_page(b, 2).error() == BodyError::reserved_not_zero));
    b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_membership_page(b, 2).error() == BodyError::truncated));
    b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_membership_page(b, 2).error() == BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(membership_pager_answers_unchanged_and_pages_one_snapshot) {
    oar::MembershipPager pager;
    int calls = 0;
    std::vector<oar::MembershipEntry> joins;
    for (std::uint64_t n = 130; n >= 1; --n) {
        joins.push_back(join(n, false, 1));
    }
    joins.push_back(join(5, false, 1));  // a duplicate is listed once
    const auto snap = [&] {
        ++calls;
        return joins;
    };
    // No snapshot yet.
    BOOST_TEST(
        (pager.page({.cursor = 4, .since = std::nullopt}, 1, snap).error() == Status::bad_request));
    auto p0 = pager.page({.cursor = 0, .since = std::nullopt}, 3, snap).value();
    BOOST_TEST(!p0.unchanged);
    BOOST_TEST(p0.generation == 3U);
    BOOST_TEST(p0.total == 130);
    BOOST_TEST(p0.entries.size() == oar::max_membership_page);
    BOOST_TEST(p0.entries.front().nic_id == 1U);  // sorted
    // Later pages come from the snapshot, whatever the generation is now.
    joins.clear();
    auto p1 = pager.page({.cursor = 120, .since = std::nullopt}, 4, snap).value();
    BOOST_TEST(p1.generation == 3U);
    BOOST_TEST(p1.entries.size() == 10U);
    BOOST_TEST(calls == 1);
    BOOST_TEST((pager.page({.cursor = 120, .since = std::nullopt}, 4, snap).error() ==
                Status::bad_request));
    // helm has generation 4: unchanged, no snapshot taken.
    auto same = pager.page({.cursor = 0, .since = 4}, 4, snap).value();
    BOOST_TEST(same.unchanged);
    BOOST_TEST(same.total == 0);
    BOOST_TEST(calls == 1);
    // Anything else reads afresh; an empty list is one empty page.
    auto empty = pager.page({.cursor = 0, .since = 3}, 4, snap).value();
    BOOST_TEST(!empty.unchanged);
    BOOST_TEST(empty.total == 0);
    BOOST_TEST(calls == 2);
    // A list longer than one report carries is cut to it.
    for (std::uint64_t n = 1; n <= oar::max_memberships + 5; ++n) {
        joins.push_back(join(n, true, 2));
    }
    BOOST_TEST(pager.page({.cursor = 0, .since = std::nullopt}, 5, snap).value().total ==
               oar::max_memberships);
}

// cold-start Requirement 5.4: helm's InstanceSecrets frame.
BOOST_AUTO_TEST_CASE(instance_secrets_round_trip_and_rules) {
    oar::InstanceSecrets s{.nic_id = 0x21, .vm_id = 0x1001, .secrets = {}};
    s.secrets.push_back({.name = "hsm.share", .value = bytes_of(1, 2, 3)});
    s.secrets.push_back({.name = "tls.key", .value = std::vector<std::byte>(4096, std::byte{7})});
    const auto frame = oar::encode_instance_secrets(s);
    BOOST_REQUIRE(frame.has_value());
    BOOST_TEST(frame->size() == oar::instance_secrets_head_size + (2 * 4) + 9 + 3 + 7 + 4096);
    const auto back = oar::decode_instance_secrets(*frame);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == s));

    // No entries: removes the NIC's secrets.
    const oar::InstanceSecrets none{.nic_id = 0x21, .vm_id = 0x1001, .secrets = {}};
    const auto empty = oar::encode_instance_secrets(none);
    BOOST_REQUIRE(empty.has_value());
    BOOST_TEST(empty->size() == oar::instance_secrets_head_size);
    BOOST_TEST((oar::decode_instance_secrets(*empty).value() == none));

    // Encoder rules.
    auto bad = s;
    bad.nic_id = 0;
    BOOST_TEST((oar::encode_instance_secrets(bad).error() == BodyError::zero_id));
    bad = s;
    std::swap(bad.secrets[0], bad.secrets[1]);  // out of order
    BOOST_TEST((oar::encode_instance_secrets(bad).error() == BodyError::bad_secret));
    bad = s;
    bad.secrets[0].name = "bad name";
    BOOST_TEST((oar::encode_instance_secrets(bad).error() == BodyError::bad_secret));
    bad = s;
    bad.secrets[0].value.clear();
    BOOST_TEST((oar::encode_instance_secrets(bad).error() == BodyError::bad_secret));
    bad = s;
    bad.secrets[1].value.push_back(std::byte{0});  // 4097 bytes
    BOOST_TEST((oar::encode_instance_secrets(bad).error() == BodyError::bad_secret));
    bad = s;
    bad.secrets.clear();
    for (char c = 'a'; c < 'a' + 9; ++c) {
        bad.secrets.push_back({.name = std::string(1, c), .value = bytes_of(1)});
    }
    BOOST_TEST((oar::encode_instance_secrets(bad).error() == BodyError::too_many_entries));

    // Decoder rules, from the good frame.
    auto f = *frame;
    f[17] = std::byte{1};  // reserved
    BOOST_TEST((oar::decode_instance_secrets(f).error() == BodyError::reserved_not_zero));
    f = *frame;
    f[oar::instance_secrets_head_size + 1] = std::byte{1};  // an entry's reserved byte
    BOOST_TEST((oar::decode_instance_secrets(f).error() == BodyError::reserved_not_zero));
    f = *frame;
    f.pop_back();
    BOOST_TEST((oar::decode_instance_secrets(f).error() == BodyError::truncated));
    f = *frame;
    f.push_back(std::byte{0});
    BOOST_TEST((oar::decode_instance_secrets(f).error() == BodyError::trailing_bytes));
    f = *frame;
    f[16] = std::byte{9};  // count
    BOOST_TEST((oar::decode_instance_secrets(f).error() == BodyError::too_many_entries));
    f = *frame;
    f[oar::instance_secrets_head_size + 4] = std::byte{' '};  // the first name's first byte
    BOOST_TEST((oar::decode_instance_secrets(f).error() == BodyError::bad_secret));
    BOOST_TEST((oar::decode_instance_secrets(std::span(*frame).first(10)).error() ==
                BodyError::truncated));

    oar::wipe(s);
    BOOST_TEST(s.secrets.empty());
}

// storage-vm-nvme task 6d: helm's ImageStores frame.
BOOST_AUTO_TEST_CASE(image_stores_round_trip_and_rules) {
    oar::ImageStores s;
    s.stores.push_back({.id = 1,
                        .text = "endpoint = https://s3.example\nbucket = images\n"
                                "access_key = AK\nsecret_key = SK\n",
                        .ca_pem = "-----BEGIN CERTIFICATE-----\n"});
    s.stores.push_back(
        {.id = 7, .text = std::string(oar::max_image_store_text, 'x'), .ca_pem = {}});
    const auto frame = oar::encode_image_stores(s);
    BOOST_REQUIRE(frame.has_value());
    BOOST_TEST(frame->size() == oar::image_stores_head_size + (2 * 8) + s.stores[0].text.size() +
                                    s.stores[0].ca_pem.size() + oar::max_image_store_text);
    const auto back = oar::decode_image_stores(*frame);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == s));

    // No entries: the role has no stores.
    const oar::ImageStores none;
    const auto empty = oar::encode_image_stores(none);
    BOOST_REQUIRE(empty.has_value());
    BOOST_TEST(empty->size() == oar::image_stores_head_size);
    BOOST_TEST((oar::decode_image_stores(*empty).value() == none));

    // Encoder rules.
    auto bad = s;
    bad.stores[0].id = 0;
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::zero_id));
    bad = s;
    std::swap(bad.stores[0], bad.stores[1]);  // out of order
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::bad_text));
    bad = s;
    bad.stores[1].id = 1;  // twice
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::bad_text));
    bad = s;
    bad.stores[0].text.clear();
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::bad_text));
    bad = s;
    bad.stores[1].text.push_back('x');
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::bad_text));
    bad = s;
    bad.stores[1].ca_pem.assign(oar::max_image_store_ca + 1, 'c');
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::bad_text));
    bad.stores.clear();
    for (std::uint16_t id = 1; id <= oar::max_image_stores + 1; ++id) {
        bad.stores.push_back({.id = id, .text = "t", .ca_pem = {}});
    }
    BOOST_TEST((oar::encode_image_stores(bad).error() == BodyError::too_many_entries));

    // Decoder rules, from the good frame.
    auto f = *frame;
    f[3] = std::byte{1};  // reserved
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::reserved_not_zero));
    f = *frame;
    f[oar::image_stores_head_size + 6] = std::byte{1};  // an entry's reserved word
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::reserved_not_zero));
    f = *frame;
    f[oar::image_stores_head_size] = std::byte{0};  // the first ID
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::zero_id));
    f = *frame;
    f[oar::image_stores_head_size] = std::byte{9};  // after the second's 7
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::bad_text));
    f = *frame;
    f.pop_back();
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::truncated));
    f = *frame;
    f.push_back(std::byte{0});
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::trailing_bytes));
    f = *frame;
    f[0] = std::byte{oar::max_image_stores + 1};  // count
    BOOST_TEST((oar::decode_image_stores(f).error() == BodyError::too_many_entries));
    BOOST_TEST(
        (oar::decode_image_stores(std::span(*frame).first(5)).error() == BodyError::truncated));

    oar::wipe(s);
    BOOST_TEST(s.stores.empty());
}

BOOST_AUTO_TEST_CASE(role_identity_round_trip_and_rules) {
    oar::RoleIdentity id{.serial = ak::proto::identity_text("BOARD-7"),
                         .firmware = ak::proto::identity_text("fw 3.1"),
                         .drives = {}};
    id.drives.push_back({.serial = ak::proto::identity_text("D-A"), .size_bytes = 1U << 30});
    id.drives.push_back({.serial = ak::proto::identity_text("D-B"), .size_bytes = 2U << 30});
    const auto body = oar::encode_role_identity(id);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::role_identity_fixed_size + (2 * oar::role_drive_size));
    BOOST_TEST((oar::decode_role_identity(*body).value() == id));
    BOOST_TEST(oar::valid_role_identity(id));

    // Encoder rules.
    auto bad = id;
    bad.serial = {};
    BOOST_TEST((oar::encode_role_identity(bad).error() == BodyError::bad_text));
    BOOST_TEST(!oar::valid_role_identity(bad));
    bad = id;
    bad.firmware[0] = '\x01';
    BOOST_TEST((oar::encode_role_identity(bad).error() == BodyError::bad_text));
    bad = id;
    std::swap(bad.drives[0], bad.drives[1]);
    BOOST_TEST((oar::encode_role_identity(bad).error() == BodyError::not_increasing));
    bad = id;
    bad.drives[1].serial = bad.drives[0].serial;
    BOOST_TEST((oar::encode_role_identity(bad).error() == BodyError::not_increasing));
    bad = id;
    bad.drives[0].size_bytes = 0;
    BOOST_TEST((oar::encode_role_identity(bad).error() == BodyError::bad_geometry));
    bad = id;
    bad.drives.resize(oar::max_role_drives + 1, id.drives[0]);
    BOOST_TEST((oar::encode_role_identity(bad).error() == BodyError::too_many_entries));

    // Decoder rules, from the good body.
    auto f = *body;
    f[0] = std::byte{1};  // reserved
    BOOST_TEST((oar::decode_role_identity(f).error() == BodyError::reserved_not_zero));
    f = *body;
    f[2] = std::byte{3};  // count
    BOOST_TEST((oar::decode_role_identity(f).error() == BodyError::truncated));
    f = *body;
    f[2] = std::byte{oar::max_role_drives + 1};
    BOOST_TEST((oar::decode_role_identity(f).error() == BodyError::too_many_entries));
    f = *body;
    f.push_back(std::byte{0});
    BOOST_TEST((oar::decode_role_identity(f).error() == BodyError::trailing_bytes));
    f = *body;
    f[6] = std::byte{0};  // the serial's first byte: empty
    BOOST_TEST((oar::decode_role_identity(f).error() == BodyError::bad_text));
    BOOST_TEST(
        (oar::decode_role_identity(std::span(*body).first(5)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(sanitize_round_trip_and_rules) {
    // The request.
    for (const auto op : {oar::SanitizeOp::start, oar::SanitizeOp::query}) {
        const auto body = oar::encode_sanitize_request(op);
        BOOST_TEST(body.size() == oar::sanitize_request_size);
        BOOST_TEST((oar::decode_sanitize_request(body).value() == op));
    }
    auto req = oar::encode_sanitize_request(oar::SanitizeOp::start);
    req[0] = std::byte{3};
    BOOST_TEST((oar::decode_sanitize_request(req).error() == BodyError::unknown_enum));
    req[0] = std::byte{1};
    req[7] = std::byte{1};
    BOOST_TEST((oar::decode_sanitize_request(req).error() == BodyError::reserved_not_zero));
    req.pop_back();
    BOOST_TEST((oar::decode_sanitize_request(req).error() == BodyError::truncated));

    // The answer.
    const oar::SanitizeStatus running{.state = oar::SanitizeState::running, .drives = {}};
    const auto r = oar::encode_sanitize_status(running);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(r->size() == oar::sanitize_fixed_size);
    BOOST_TEST((oar::decode_sanitize_status(*r).value() == running));
    oar::SanitizeStatus done{.state = oar::SanitizeState::done, .drives = {}};
    done.drives.push_back({.serial = ak::proto::identity_text("D-A"),
                           .result = ak::proto::SanitizeResult::sanitized_crypto});
    done.drives.push_back(
        {.serial = ak::proto::identity_text("D-B"), .result = ak::proto::SanitizeResult::failed});
    const auto body = oar::encode_sanitize_status(done);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::sanitize_fixed_size + (2 * oar::sanitize_drive_size));
    BOOST_TEST((oar::decode_sanitize_status(*body).value() == done));

    auto bad = done;
    bad.state = oar::SanitizeState::running;  // results only once done
    BOOST_TEST((oar::encode_sanitize_status(bad).error() == BodyError::too_many_entries));
    bad = done;
    std::swap(bad.drives[0], bad.drives[1]);
    BOOST_TEST((oar::encode_sanitize_status(bad).error() == BodyError::not_increasing));
    bad = done;
    bad.drives[0].serial = {};
    BOOST_TEST((oar::encode_sanitize_status(bad).error() == BodyError::bad_text));
    bad = done;
    bad.drives[0].result = static_cast<ak::proto::SanitizeResult>(9);
    BOOST_TEST((oar::encode_sanitize_status(bad).error() == BodyError::unknown_enum));

    auto f = *body;
    f[0] = std::byte{7};  // state
    BOOST_TEST((oar::decode_sanitize_status(f).error() == BodyError::unknown_enum));
    f = *body;
    f[1] = std::byte{1};
    BOOST_TEST((oar::decode_sanitize_status(f).error() == BodyError::reserved_not_zero));
    f = *body;
    f[oar::sanitize_fixed_size + oar::sanitize_drive_size - 1] = std::byte{1};  // a drive's pad
    BOOST_TEST((oar::decode_sanitize_status(f).error() == BodyError::reserved_not_zero));
    f = *body;
    f.push_back(std::byte{0});
    BOOST_TEST((oar::decode_sanitize_status(f).error() == BodyError::trailing_bytes));
    f = *body;
    f[2] = std::byte{3};
    BOOST_TEST((oar::decode_sanitize_status(f).error() == BodyError::truncated));
    BOOST_TEST(
        (oar::decode_sanitize_status(std::span(*body).first(4)).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(identity_options_build_a_role_identity) {
    oar::RoleIdentity id;
    BOOST_TEST(!oar::parse_identity_option("--sideband", "x", id).has_value());
    BOOST_TEST(oar::parse_identity_option("--serial", "SN-1", id).value());
    BOOST_TEST(oar::parse_identity_option("--firmware", "1.2", id).value());
    BOOST_TEST(oar::parse_identity_option("--drive-serial", "Z9:4096", id).value());
    BOOST_TEST(oar::parse_identity_option("--drive-serial", "A:1:8192", id).value());  // last colon
    BOOST_REQUIRE(id.drives.size() == 2U);  // kept in serial order
    BOOST_TEST(ak::proto::identity_text_view(id.drives[0].serial) == "A:1");
    BOOST_TEST(id.drives[0].size_bytes == 8192U);
    BOOST_TEST(oar::valid_role_identity(id));

    BOOST_TEST(!oar::parse_identity_option("--serial", "", id).value());
    BOOST_TEST(!oar::parse_identity_option("--serial", std::string(33, 'x'), id).value());
    BOOST_TEST(!oar::parse_identity_option("--drive-serial", "Z9:4096", id).value());  // twice
    BOOST_TEST(!oar::parse_identity_option("--drive-serial", "nosize", id).value());
    BOOST_TEST(!oar::parse_identity_option("--drive-serial", "Q:0", id).value());
    BOOST_TEST(!oar::parse_identity_option("--drive-serial", "Q:12x", id).value());
    BOOST_TEST(!oar::parse_identity_option("--drive-serial", ":12", id).value());
    BOOST_TEST(id.drives.size() == 2U);

    // Drives alone are no identity: --serial is needed.
    oar::RoleIdentity drives_only;
    BOOST_TEST(oar::parse_identity_option("--drive-serial", "D:1", drives_only).value());
    BOOST_TEST(!oar::valid_role_identity(drives_only));
}

// vpc-internet-gateways task 6: the edge role's status and meters.
BOOST_AUTO_TEST_CASE(edge_mirrors_match_proto) {
    BOOST_TEST(oar::max_edge_mapping_frame == ak::proto::max_edge_mapping_size);
    BOOST_TEST(oar::edge_usage_entry_size == ak::proto::edge_usage_entry_size);
    BOOST_TEST(oar::edge_status_gap == ak::proto::edge_applied_gap);
    BOOST_TEST(oar::edge_status_overflow == ak::proto::edge_applied_overflow);
    BOOST_TEST(oar::response_head_size + oar::edge_usage_head_size +
                   (oar::max_edge_usage_page * oar::edge_usage_entry_size) <=
               oar::max_body_size);
    BOOST_TEST(oar::response_head_size + oar::edge_usage_head_size +
                   ((oar::max_edge_usage_page + 1) * oar::edge_usage_entry_size) >
               oar::max_body_size);
}

BOOST_AUTO_TEST_CASE(edge_status_round_trip_and_rules) {
    const oar::EdgeStatus st{.epoch = 9,
                             .snapshot_id = 0x1111,
                             .applied_sequence = 0x2222,
                             .entries = 3,
                             .capacity = 10,
                             .gap = true,
                             .overflow = false};
    auto body = oar::encode_edge_status(st);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::edge_status_body_size);
    BOOST_TEST(std::to_integer<int>((*body)[24]) == 1);  // flags: gap
    BOOST_TEST(std::to_integer<int>((*body)[32]) == 9);  // epoch
    BOOST_TEST((oar::decode_edge_status(*body).value() == st));

    auto bad = st;
    bad.epoch = 0;
    BOOST_TEST((oar::encode_edge_status(bad).error() == BodyError::zero_id));
    bad = st;
    bad.capacity = 0;
    bad.entries = 0;
    BOOST_TEST((oar::encode_edge_status(bad).error() == BodyError::too_many_entries));
    bad = st;
    bad.entries = 11;
    BOOST_TEST((oar::encode_edge_status(bad).error() == BodyError::too_many_entries));

    auto b = *body;
    b[24] = std::byte{0x04};
    BOOST_TEST((oar::decode_edge_status(b).error() == BodyError::reserved_not_zero));
    for (std::size_t off = 25; off < 32; ++off) {
        b = *body;
        b[off] = std::byte{1};
        BOOST_TEST((oar::decode_edge_status(b).error() == BodyError::reserved_not_zero));
    }
    b = *body;
    b[32] = std::byte{0};
    BOOST_TEST((oar::decode_edge_status(b).error() == BodyError::zero_id));
    b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_edge_status(b).error() == BodyError::truncated));
    b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_edge_status(b).error() == BodyError::trailing_bytes));
}

namespace {

auto edge_meter(std::uint8_t family, std::uint8_t tail) -> ak::proto::EdgeUsageEntry {
    ak::proto::EdgeUsageEntry e{.family = family};
    e.address[0] = family == 4 ? std::byte{198} : std::byte{0x20};
    e.address[family == 4 ? 3 : 15] = std::byte{tail};
    e.packets_out = tail;
    e.bytes_in = tail * 100ULL;
    return e;
}

}  // namespace

BOOST_AUTO_TEST_CASE(edge_usage_request_and_page) {
    const auto req = oar::encode_edge_usage_request(70000);
    BOOST_TEST(req.size() == oar::edge_usage_request_size);
    BOOST_TEST(oar::decode_edge_usage_request(req).value() == 70000U);
    auto r = req;
    r[4] = std::byte{1};
    BOOST_TEST((oar::decode_edge_usage_request(r).error() == BodyError::reserved_not_zero));
    BOOST_TEST(
        (oar::decode_edge_usage_request(std::span{req}.first(4)).error() == BodyError::truncated));

    const oar::EdgeUsagePage page{.total = 70002, .entries = {edge_meter(4, 1), edge_meter(6, 1)}};
    auto body = oar::encode_edge_usage_page(page, 70000);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::edge_usage_head_size + (2 * oar::edge_usage_entry_size));
    BOOST_TEST((oar::decode_edge_usage_page(*body, 70000).value() == page));
    BOOST_TEST((oar::decode_edge_usage_page(*body, 70001).error() == BodyError::bad_chunk));
    BOOST_TEST((oar::encode_edge_usage_page({.total = 2, .entries = {}}, 0).error() ==
                BodyError::bad_chunk));
    BOOST_TEST(oar::encode_edge_usage_page({.total = 0, .entries = {}}, 0).has_value());

    auto bad = page;
    std::swap(bad.entries[0], bad.entries[1]);
    BOOST_TEST((oar::encode_edge_usage_page(bad, 70000).error() == BodyError::not_increasing));
    bad = page;
    bad.entries[0].family = 5;
    BOOST_TEST((oar::encode_edge_usage_page(bad, 70000).error() == BodyError::bad_address));
    bad = page;
    bad.entries[0].address[5] = std::byte{1};  // IPv4 with a tail
    BOOST_TEST((oar::encode_edge_usage_page(bad, 70000).error() == BodyError::bad_address));
    bad = {.total = 100,
           .entries = std::vector<ak::proto::EdgeUsageEntry>(oar::max_edge_usage_page + 1)};
    BOOST_TEST((oar::encode_edge_usage_page(bad, 0).error() == BodyError::too_many_entries));

    auto b = *body;
    b[6] = std::byte{1};  // reserved head
    BOOST_TEST((oar::decode_edge_usage_page(b, 70000).error() == BodyError::reserved_not_zero));
    b = *body;
    b[oar::edge_usage_head_size + 1] = std::byte{1};  // entry reserved
    BOOST_TEST((oar::decode_edge_usage_page(b, 70000).error() == BodyError::reserved_not_zero));
    b = *body;
    // The IPv6 entry turned into 32.0.0.0 now sorts before 198.0.0.1.
    b[oar::edge_usage_head_size + oar::edge_usage_entry_size] = std::byte{4};
    b[oar::edge_usage_head_size + oar::edge_usage_entry_size + 8 + 15] = std::byte{0};
    BOOST_TEST((oar::decode_edge_usage_page(b, 70000).error() == BodyError::not_increasing));
    b[oar::edge_usage_head_size + oar::edge_usage_entry_size + 8 + 15] = std::byte{1};
    BOOST_TEST((oar::decode_edge_usage_page(b, 70000).error() == BodyError::bad_address));
    b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_edge_usage_page(b, 70000).error() == BodyError::truncated));
}

BOOST_AUTO_TEST_CASE(edge_usage_pager_pages_one_snapshot) {
    oar::EdgeUsagePager pager;
    int calls = 0;
    std::vector<ak::proto::EdgeUsageEntry> meters;
    for (int n = 100; n >= 1; --n) {
        meters.push_back(edge_meter(4, static_cast<std::uint8_t>(n)));
    }
    meters.push_back(edge_meter(4, 7));  // a duplicate is dropped
    const auto snap = [&] {
        ++calls;
        return meters;
    };
    BOOST_TEST((pager.page(1, snap).error() == Status::bad_request));
    auto p0 = pager.page(0, snap).value();
    BOOST_TEST(p0.total == 100U);
    BOOST_TEST(p0.entries.size() == oar::max_edge_usage_page);
    BOOST_TEST(std::to_integer<int>(p0.entries.front().address[3]) == 1);
    auto p2 = pager.page(92, snap).value();
    BOOST_TEST(p2.entries.size() == 8U);
    BOOST_TEST(calls == 1);
    BOOST_TEST((pager.page(92, snap).error() == Status::bad_request));
}

// vpc-internet-gateways task 8: a host role's NAT gateway meters.
namespace {

auto nat_meter(std::uint64_t gateway, std::uint32_t flows) -> ak::proto::NatUsageEntry {
    return {.gateway_id = gateway,
            .vni = 0x123456,
            .blocks_held = 3,
            .pressure = gateway % 2 == 0,
            .flows_in_use = flows,
            .busiest_ports = flows / 2,
            .drop_nat_ports = gateway * 10,
            .drop_nat_protocol = 4};
}

}  // namespace

BOOST_AUTO_TEST_CASE(nat_mirrors_match_proto) {
    BOOST_TEST(oar::nat_usage_entry_size == ak::proto::nat_usage_entry_size);
    BOOST_TEST(oar::response_head_size + oar::nat_usage_head_size +
                   (oar::max_nat_usage_page * oar::nat_usage_entry_size) <=
               oar::max_body_size);
    BOOST_TEST(oar::response_head_size + oar::nat_usage_head_size +
                   ((oar::max_nat_usage_page + 1) * oar::nat_usage_entry_size) >
               oar::max_body_size);
}

BOOST_AUTO_TEST_CASE(nat_usage_request_and_page) {
    const auto req = oar::encode_nat_usage_request(300);
    BOOST_TEST(req.size() == oar::nat_usage_request_size);
    BOOST_TEST(oar::decode_nat_usage_request(req).value() == 300U);
    auto r = req;
    r[7] = std::byte{1};
    BOOST_TEST((oar::decode_nat_usage_request(r).error() == BodyError::reserved_not_zero));
    BOOST_TEST(
        (oar::decode_nat_usage_request(std::span{req}.first(4)).error() == BodyError::truncated));
    BOOST_TEST((oar::decode_nat_usage_request(oar::encode_nat_usage_request(0x10001)).error() ==
                BodyError::bad_chunk));

    const oar::NatUsagePage page{
        .total = 302, .epoch = 0xABCD, .entries = {nat_meter(5, 10), nat_meter(6, 20)}};
    auto body = oar::encode_nat_usage_page(page, 300);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() == oar::nat_usage_head_size + (2 * oar::nat_usage_entry_size));
    BOOST_TEST(std::to_integer<int>((*body)[8]) == 0xCD);  // epoch
    BOOST_TEST((oar::decode_nat_usage_page(*body, 300).value() == page));
    BOOST_TEST((oar::decode_nat_usage_page(*body, 301).error() == BodyError::bad_chunk));
    BOOST_TEST((oar::encode_nat_usage_page({.total = 2, .epoch = 1, .entries = {}}, 0).error() ==
                BodyError::bad_chunk));
    BOOST_TEST(oar::encode_nat_usage_page({.total = 0, .epoch = 1, .entries = {}}, 0).has_value());
    BOOST_TEST((oar::encode_nat_usage_page({.total = 0, .epoch = 0, .entries = {}}, 0).error() ==
                BodyError::zero_id));

    auto bad = page;
    std::swap(bad.entries[0], bad.entries[1]);
    BOOST_TEST((oar::encode_nat_usage_page(bad, 300).error() == BodyError::not_increasing));
    bad = page;
    bad.entries[0].gateway_id = 0;
    BOOST_TEST((oar::encode_nat_usage_page(bad, 300).error() == BodyError::zero_id));
    bad = page;
    bad.entries[0].vni = 0x1000000;
    BOOST_TEST((oar::encode_nat_usage_page(bad, 300).error() == BodyError::bad_vni));
    bad = page;
    bad.entries[0].blocks_held = 17;
    BOOST_TEST((oar::encode_nat_usage_page(bad, 300).error() == BodyError::too_many_entries));
    bad = page;
    bad.entries[0].busiest_ports = 11;  // more than its flows
    BOOST_TEST((oar::encode_nat_usage_page(bad, 300).error() == BodyError::too_many_entries));
    bad = {.total = 200,
           .epoch = 1,
           .entries = std::vector<ak::proto::NatUsageEntry>(oar::max_nat_usage_page + 1)};
    BOOST_TEST((oar::encode_nat_usage_page(bad, 0).error() == BodyError::too_many_entries));

    auto b = *body;
    b[6] = std::byte{1};  // reserved head
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    std::fill_n(b.begin() + 8, 8, std::byte{0});  // epoch
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::zero_id));
    b = *body;
    b[oar::nat_usage_head_size + 14] = std::byte{0x02};  // unknown flag
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    b[oar::nat_usage_head_size + 15] = std::byte{1};  // entry reserved
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    b[oar::nat_usage_head_size + oar::nat_usage_entry_size] = std::byte{4};  // gateway 6 -> 4
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::not_increasing));
    b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::truncated));
    b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_nat_usage_page(b, 300).error() == BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(nat_usage_pager_pages_one_snapshot) {
    oar::NatUsagePager pager{0x77};
    int calls = 0;
    std::vector<ak::proto::NatUsageEntry> meters;
    for (std::uint64_t n = 150; n >= 1; --n) {
        meters.push_back(nat_meter(n, 4));
    }
    meters.push_back(nat_meter(9, 4));  // a duplicate is dropped
    const auto snap = [&] {
        ++calls;
        return meters;
    };
    BOOST_TEST((pager.page(1, snap).error() == Status::bad_request));
    auto p0 = pager.page(0, snap).value();
    BOOST_TEST(p0.total == 150U);
    BOOST_TEST(p0.epoch == 0x77U);
    BOOST_TEST(p0.entries.size() == oar::max_nat_usage_page);
    BOOST_TEST(p0.entries.front().gateway_id == 1U);
    auto p1 = pager.page(oar::max_nat_usage_page, snap).value();
    BOOST_TEST(p1.entries.size() == 150U - oar::max_nat_usage_page);
    BOOST_TEST(p1.entries.back().gateway_id == 150U);
    BOOST_TEST(calls == 1);
    BOOST_TEST((pager.page(oar::max_nat_usage_page, snap).error() == Status::bad_request));
    // An empty snapshot is one empty page.
    meters.clear();
    auto empty = pager.page(0, snap).value();
    BOOST_TEST(empty.total == 0U);
    BOOST_TEST(empty.entries.empty());
}

BOOST_AUTO_TEST_CASE(names) {
    BOOST_TEST(std::string_view{oar::to_string(Status::busy)} == "busy");
    BOOST_TEST(std::string_view{oar::to_string(BodyError::bad_group)} == "bad_group");
    BOOST_TEST(std::string_view{oar::to_string(oar::Role::gpu)} == "gpu");
    BOOST_TEST(std::string_view{oar::to_string(oar::HealthState::faulted)} == "faulted");
    BOOST_TEST(std::string_view{oar::to_string(BodyError::bad_chunk)} == "bad_chunk");
    BOOST_TEST(std::string_view{oar::to_string(BodyError::bad_address)} == "bad_address");
    BOOST_TEST(std::string_view{oar::to_string(BodyError::bad_geometry)} == "bad_geometry");
    BOOST_TEST(std::string_view{oar::to_string(BodyError::bad_key_length)} == "bad_key_length");
    BOOST_TEST(oar::role_serves(oar::Role::gpu, FunctionType::gpu_vf));
    BOOST_TEST(!oar::role_serves(oar::Role::net, FunctionType::blk_fn));
}

BOOST_AUTO_TEST_SUITE_END()

// fleet-scale-networking task 9.
namespace {

auto stream_entry(std::uint32_t vni) -> ak::proto::StreamVniStatus {
    return {.vni = vni,
            .incarnation = 2,
            .sequence = vni * 100ULL,
            .flags = ak::proto::stream_vni_serving,
            .oldest_hold_ms = 0};
}

}  // namespace

BOOST_AUTO_TEST_CASE(stream_status_request_and_page) {
    const auto req = oar::encode_stream_status_request(300);
    BOOST_TEST(req.size() == oar::stream_status_request_size);
    BOOST_TEST(oar::decode_stream_status_request(req).value() == 300U);
    auto r = req;
    r[7] = std::byte{1};
    BOOST_TEST((oar::decode_stream_status_request(r).error() == BodyError::reserved_not_zero));
    BOOST_TEST((oar::decode_stream_status_request(std::span{req}.first(4)).error() ==
                BodyError::truncated));
    BOOST_TEST(
        (oar::decode_stream_status_request(oar::encode_stream_status_request(0x1000001)).error() ==
         BodyError::bad_chunk));

    oar::StreamStatusPage page{.total = 302, .role = {}, .entries = {}};
    page.role.bulk_up = true;
    page.role.nic_entries = {.use = 9, .budget = 1'048'576};
    page.role.refused = 0x55;
    page.role.bulk_failures = 0x66;
    page.entries = {stream_entry(5), stream_entry(6)};
    auto body = oar::encode_stream_status_page(page, 300);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->size() ==
               oar::stream_status_head_size + (2 * ak::proto::stream_status_entry_size));
    BOOST_TEST(std::to_integer<int>((*body)[6]) == 1);       // bulk up
    BOOST_TEST(std::to_integer<int>((*body)[8]) == 9);       // NIC entries in use
    BOOST_TEST(std::to_integer<int>((*body)[56]) == 0x55);   // refused
    BOOST_TEST(std::to_integer<int>((*body)[104]) == 0x66);  // failed bulk attempts
    BOOST_TEST((oar::decode_stream_status_page(*body, 300).value() == page));
    BOOST_TEST((oar::decode_stream_status_page(*body, 301).error() == BodyError::bad_chunk));
    BOOST_TEST(
        (oar::encode_stream_status_page({.total = 2, .role = {}, .entries = {}}, 0).error() ==
         BodyError::bad_chunk));
    BOOST_TEST(
        oar::encode_stream_status_page({.total = 0, .role = {}, .entries = {}}, 0).has_value());
    // One full page fits one message.
    oar::StreamStatusPage full{.total = 1000, .role = {}, .entries = {}};
    for (std::uint32_t v = 1; v <= oar::max_stream_status_page; ++v) {
        full.entries.push_back(stream_entry(v));
    }
    BOOST_TEST(oar::encode_stream_status_page(full, 0).value().size() <= 4056U);

    auto bad = page;
    std::swap(bad.entries[0], bad.entries[1]);
    BOOST_TEST((oar::encode_stream_status_page(bad, 300).error() == BodyError::not_increasing));
    bad = page;
    bad.entries[0].vni = 0;
    BOOST_TEST((oar::encode_stream_status_page(bad, 300).error() == BodyError::bad_vni));
    bad = page;
    bad.entries[0].flags = 0x40;
    BOOST_TEST((oar::encode_stream_status_page(bad, 300).error() == BodyError::reserved_not_zero));
    full.entries.push_back(stream_entry(0x2000));
    BOOST_TEST((oar::encode_stream_status_page(full, 0).error() == BodyError::too_many_entries));

    auto b = *body;
    b[6] = std::byte{2};  // unknown head flag
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    b[7] = std::byte{1};  // reserved head byte
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    b[52] = std::byte{1};  // reserved after the pending notices
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    b[oar::stream_status_head_size + 17] = std::byte{1};  // entry reserved
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::reserved_not_zero));
    b = *body;
    b[oar::stream_status_head_size + ak::proto::stream_status_entry_size] = std::byte{4};  // 6 -> 4
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::not_increasing));
    b = *body;
    b.pop_back();
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::truncated));
    b = *body;
    b.push_back(std::byte{0});
    BOOST_TEST((oar::decode_stream_status_page(b, 300).error() == BodyError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(stream_status_pager_pages_one_snapshot) {
    oar::StreamStatusPager pager;
    int calls = 0;
    oar::StreamStatusPager::Snapshot fresh;
    fresh.role.refused = 3;
    for (std::uint32_t v = 200; v >= 1; --v) {
        fresh.vnis.push_back(stream_entry(v));
    }
    fresh.vnis.push_back(stream_entry(9));  // a duplicate is dropped
    const auto snap = [&] {
        ++calls;
        return fresh;
    };
    BOOST_TEST((pager.page(1, snap).error() == Status::bad_request));
    auto p0 = pager.page(0, snap).value();
    BOOST_TEST(p0.total == 200U);
    BOOST_TEST(p0.role.refused == 3U);
    BOOST_TEST(p0.entries.size() == oar::max_stream_status_page);
    BOOST_TEST(p0.entries.front().vni == 1U);
    auto p1 = pager.page(oar::max_stream_status_page, snap).value();
    BOOST_TEST(p1.entries.size() == 200U - oar::max_stream_status_page);
    BOOST_TEST(p1.entries.back().vni == 200U);
    BOOST_TEST(p1.role.refused == 3U);  // every page repeats the head
    BOOST_TEST(calls == 1);
    BOOST_TEST((pager.page(oar::max_stream_status_page, snap).error() == Status::bad_request));
    fresh.vnis.clear();
    auto empty = pager.page(0, snap).value();
    BOOST_TEST(empty.total == 0U);
    BOOST_TEST(empty.entries.empty());
}

// bluefield2-control-card task 12: what a role still serves for a VM.
BOOST_AUTO_TEST_CASE(held_functions_round_trip_page_and_rules) {
    const auto req = oar::encode_held_functions_request(0x0203);
    BOOST_TEST((req == ak::test::bytes_of(0x03, 0x02, 0, 0)));
    BOOST_TEST(oar::decode_held_functions_request(req).value() == 0x0203U);
    BOOST_TEST((oar::decode_held_functions_request(ak::test::bytes_of(0, 0, 1, 0)).error() ==
                oar::BodyError::reserved_not_zero));
    BOOST_TEST((oar::decode_held_functions_request(ak::test::bytes_of(0, 0, 0)).error() ==
                oar::BodyError::truncated));

    const oar::HeldFunctions held{
        .functions = {{.fn = 2, .type = ak::helm::FunctionType::nic_vf, .vm_id = 0x1122},
                      {.fn = 7, .type = ak::helm::FunctionType::blk_fn, .vm_id = 9}},
        .more = false};
    const auto b = oar::encode_held_functions(held, 1).value();
    BOOST_TEST(b.size() == oar::held_functions_head_size + (2 * oar::held_function_size));
    BOOST_TEST((oar::decode_held_functions(b, 1).value() == held));
    // Below the request's start, out of order, VM 0, a reserved byte set.
    BOOST_TEST((oar::decode_held_functions(b, 3).error() == oar::BodyError::not_increasing));
    BOOST_TEST((oar::encode_held_functions(
                    {.functions = {held.functions[1], held.functions[0]}, .more = false}, 0)
                    .error() == oar::BodyError::not_increasing));
    BOOST_TEST((oar::encode_held_functions(
                    {.functions = {{.fn = 1, .type = ak::helm::FunctionType::nic_vf, .vm_id = 0}},
                     .more = false},
                    0)
                    .error() == oar::BodyError::zero_id));
    for (const std::size_t at :
         {std::size_t{3}, std::size_t{7}, std::size_t{11}, std::size_t{12}}) {
        auto bad = b;
        bad[at] = std::byte{1};
        BOOST_TEST(
            (oar::decode_held_functions(bad, 1).error() == oar::BodyError::reserved_not_zero),
            "byte " << at);
    }
    auto bad = b;
    bad[2] = std::byte{2};
    BOOST_TEST((oar::decode_held_functions(bad, 1).error() == oar::BodyError::unknown_enum));
    bad = b;
    bad.pop_back();
    BOOST_TEST((oar::decode_held_functions(bad, 1).error() == oar::BodyError::truncated));
    // More with nothing to ask after.
    BOOST_TEST((oar::encode_held_functions({.functions = {}, .more = true}, 0).error() ==
                oar::BodyError::bad_chunk));

    // Pages: max_held_functions at a time, from the request's start.
    std::vector<oar::HeldFunction> many;
    for (std::uint16_t fn = 0; fn < oar::max_held_functions + 10; ++fn) {
        many.push_back({.fn = fn, .type = ak::helm::FunctionType::nic_vf, .vm_id = 1U + fn});
    }
    const auto first = oar::page_held_functions(many, 0);
    BOOST_TEST(first.functions.size() == oar::max_held_functions);
    BOOST_TEST(first.more);
    const auto next = oar::page_held_functions(many, first.functions.back().fn + 1);
    BOOST_TEST(next.functions.size() == 10U);
    BOOST_TEST(!next.more);
    BOOST_TEST(oar::encode_held_functions(first, 0).has_value());
}
