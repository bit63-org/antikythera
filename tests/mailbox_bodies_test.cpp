// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-control-plane/ Requirements 1, 3.5 and 10.1: every
// command, response and event body.

#define BOOST_TEST_MODULE mailbox_bodies_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "helm/mailbox.hpp"
#include "test_support.hpp"

namespace mb = ak::helm::mailbox;
using ak::test::bytes_of;
using ak::test::unit_timeout_seconds;
using mb::BodyError;

namespace {

constexpr std::uint64_t sample_seq = 9;
constexpr std::uint64_t vm_a = 0x1111'2222'3333'4444;
constexpr std::uint64_t vm_b = 7;
constexpr std::uint64_t volume = 0x55;
constexpr std::uint32_t volume_gib = 100;
constexpr std::uint32_t vni = 0xAB'CDEF;
constexpr std::uint16_t timeout_s = 30;
constexpr std::uint32_t exit_status = 0x8000'0001;
constexpr std::uint64_t fault_detail = 0xDEAD'BEEF'0000'1000;
constexpr std::uint8_t fault_slot = 3;
constexpr std::uint16_t sample_vcpus = 2;
constexpr std::uint32_t sample_memory_mib = 4096;

constexpr mb::DeviceRef nic{.slot = 2, .type = mb::DeviceType::nic_vf, .function = 0x0102};
constexpr mb::DeviceRef blk{.slot = 4, .type = mb::DeviceType::blk_fn, .function = 1};
constexpr mb::DeviceRef gpu{.slot = 6, .type = mb::DeviceType::gpu_vf, .function = 9};
constexpr mb::DeviceRef drive{.slot = 9, .type = mb::DeviceType::nvme_drive, .function = 0};
constexpr mb::DeviceRef drive2{.slot = 9, .type = mb::DeviceType::nvme_drive, .function = 1};

// Body offsets used to corrupt one field at a time.
constexpr std::size_t after_vm_id = 8;
constexpr std::size_t after_two_ids = 16;
constexpr std::size_t device_type_in_ref = 1;
constexpr std::size_t timeout_in_tail = 4;  // offsets from the start of the device ref
constexpr std::size_t policy_in_tail = 6;
constexpr std::size_t rsvd_in_tail = 7;

constexpr std::byte zero{0};
constexpr std::byte nonzero{1};
constexpr std::byte bad_device_type{6};
constexpr std::byte wait_policy{3};  // DETACH_VOLUME only
constexpr std::byte bad_policy{4};
constexpr std::uint8_t too_long_timeout = 0x59;  // low byte of 601 (0x0259)
constexpr std::uint8_t too_long_timeout_hi = 0x02;

constexpr mb::KeyId sample_key = 1;
constexpr mb::ServerId sample_server = 7;
constexpr std::uint64_t nic_id = 0x10;
constexpr mb::Mac guest_mac{std::byte{0x02}, std::byte{0x00}, std::byte{0x00},
                            std::byte{0x00}, std::byte{0x00}, std::byte{0x10}};

// ATTACH_DEVICE body offsets past the device ref (protocol v3).
constexpr std::size_t attach_vni = 12;
constexpr std::size_t attach_nic_id = 16;
constexpr std::size_t attach_mac = 24;
constexpr std::size_t attach_rsvd = 30;
constexpr std::byte multicast_mac{0x03};  // locally administered but multicast
constexpr std::byte vendor_mac{0x00};     // unicast but universally administered
constexpr std::uint16_t image_store = 3;
constexpr std::size_t image_store_offset = 20;  // in an image CREATE_VOLUME
constexpr std::size_t image_name_offset = 24;
constexpr std::size_t image_volume_body_len = 56;

auto sig() -> std::array<std::byte, mb::signature_size> {
    return {};
}

auto message(mb::Type type, std::span<const std::byte> body) -> mb::Message {
    mb::Header h;
    h.type = type;
    h.seq = sample_seq;
    h.body_len = static_cast<std::uint16_t>(body.size());
    // Commands name their signing key and server, responses and events don't.
    h.key_id = mb::is_command(type) ? sample_key : mb::no_key_id;
    h.server_id = mb::is_command(type) ? sample_server : mb::no_server_id;
    auto slot = mb::encode(h, body, sig());
    BOOST_REQUIRE(slot.has_value());
    auto msg = mb::decode(*slot);
    BOOST_REQUIRE(msg.has_value());
    return *msg;
}

auto message(const mb::Body& body) -> mb::Message {
    return message(mb::type_of(body), mb::encode_body(body));
}

auto decode_error(mb::Type type, std::span<const std::byte> body) -> BodyError {
    auto r = mb::decode_body(message(type, body));
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

// Encodes a valid body, overwrites one byte, and expects invalid_field.
auto expect_invalid(const mb::Body& body, std::size_t offset, std::byte value) -> void {
    auto bytes = mb::encode_body(body);
    BOOST_REQUIRE(offset < bytes.size());
    bytes[offset] = value;
    BOOST_TEST((decode_error(mb::type_of(body), bytes) == BodyError::invalid_field));
}

auto nic_attach() -> mb::AttachDevice {
    return {.vm_id = vm_a, .device = nic, .vni = vni, .nic_id = nic_id, .mac = guest_mac};
}

auto convert() -> mb::ConvertVolume {
    return {.local_volume_id = volume,
            .owner_vm = vm_a,
            .network_volume_id = volume + 1,
            .direction = mb::ConvertDirection::to_network,
            .mib_per_s = 200};
}

auto image_volume() -> mb::CreateVolume {
    mb::ImageName name{};
    name.fill(std::byte{0x5A});
    name[0] = std::byte{0x01};
    return {.volume_id = volume,
            .owner_vm = vm_a,
            .size_gib = volume_gib,
            .image_store = image_store,
            .image_name = name};
}

auto ok_response() -> mb::Response {
    mb::Response r;
    r.in_reply_to = sample_seq;
    r.command = mb::Type::attach_device;
    r.status = mb::Status::accepted;
    return r;
}

// hull-host-agent task 13c: PROVISIONED, the frame's epoch and digest.
auto provisioned() -> mb::Provisioned {
    mb::Provisioned p{.boot_epoch = 0x0000'0001'0000'0009, .sha256 = {}};
    for (std::size_t i = 0; i < p.sha256.size(); ++i) {
        p.sha256[i] = static_cast<std::byte>(0xA0 + i);
    }
    return p;
}

auto direct_sanitized() -> mb::DriveSanitized {
    return {.service = mb::sanitized_direct_drive,
            .slot = drive.slot,
            .result = mb::SanitizeResult::ok,
            .action = 4,
            .serial = mb::drive_serial_field("S1")};
}

auto direct_drive_event() -> mb::DirectDriveEvent {
    return {.slot = drive.slot,
            .state = mb::DirectDriveState::in_use,
            .function = 1,
            .size_bytes = 3'840'755'982'336,
            .serial = mb::drive_text_field<mb::drive_serial_size>("S1"),
            .firmware = mb::drive_text_field<mb::drive_firmware_size>("1.2.3"),
            .model = mb::drive_text_field<mb::drive_model_size>("Model\x01 X")};
}

auto every_body() -> std::vector<mb::Body> {
    mb::Response with_payload;
    with_payload.in_reply_to = sample_seq;
    with_payload.command = mb::Type::list_vms;
    with_payload.status = mb::Status::ok;
    with_payload.payload_len = 3;
    with_payload.payload[0] = std::byte{0xAA};
    with_payload.payload[2] = std::byte{0xCC};

    mb::Response full_payload = with_payload;
    full_payload.payload_len = mb::max_response_payload;

    return {
        mb::ListVms{},
        mb::VmStatus{.vm_id = vm_a},
        mb::CreateVm{.vm_id = vm_a, .vcpus = sample_vcpus, .memory_mib = sample_memory_mib},
        mb::DestroyVm{.vm_id = vm_a, .persist_volumes = true},
        nic_attach(),
        mb::AttachDevice{.vm_id = vm_a, .device = gpu},
        mb::DetachDevice{.vm_id = vm_a,
                         .device = nic,
                         .timeout_s = timeout_s,
                         .policy = mb::DetachPolicy::destroy_vm},
        mb::CreateVolume{.volume_id = volume, .owner_vm = vm_a, .size_gib = volume_gib},
        mb::CreateVolume{.volume_id = volume, .owner_vm = vm_a, .size_gib = mb::max_volume_gib},
        image_volume(),
        mb::DeleteVolume{.volume_id = volume},
        mb::AttachVolume{.volume_id = volume, .vm_id = vm_a, .device = blk},
        mb::AttachVolume{.volume_id = volume,
                         .vm_id = vm_a,
                         .device = blk,
                         .interface = mb::volume_interface_nvme},
        mb::AttachVolume{.volume_id = volume,
                         .vm_id = vm_a,
                         .device = {.slot = blk.slot, .type = blk.type, .function = 0x8001},
                         .interface = mb::volume_interface_iscsi},
        mb::DetachVolume{.volume_id = volume,
                         .vm_id = vm_a,
                         .device = blk,
                         .timeout_s = mb::max_detach_timeout_s,
                         .policy = mb::DetachPolicy::force},
        mb::DetachVolume{.volume_id = volume,
                         .vm_id = vm_a,
                         .device = blk,
                         .timeout_s = timeout_s,
                         .policy = mb::DetachPolicy::wait},
        mb::RewrapVolume{.volume_id = volume, .from_vm = vm_a, .to_vm = vm_b},
        mb::WithdrawDetach{.volume_id = volume, .vm_id = vm_a, .device = blk},
        convert(),
        mb::ConvertVolume{.local_volume_id = volume,
                          .owner_vm = vm_a,
                          .network_volume_id = volume + 1,
                          .direction = mb::ConvertDirection::to_local,
                          .mib_per_s = 0},
        mb::CreateNetwork{.vni = vni},
        mb::DeleteNetwork{.vni = mb::max_vni},
        ok_response(),
        with_payload,
        full_payload,
        mb::VmExited{
            .vm_id = vm_a, .exit_status = exit_status, .reason = mb::ExitReason::vmm_failure},
        mb::DeviceReleased{.vm_id = vm_a, .device = nic, .reset = mb::ResetResult::failed},
        mb::HostFault{
            .code = mb::FaultCode::iommu_fault, .slot = fault_slot, .detail = fault_detail},
        mb::HostFault{.code = mb::FaultCode::agent_restarted},
        mb::ScrubDone{.device = gpu, .result = mb::ScrubResult::ok},
        mb::BootReleased{.boot_epoch = 0x0102030405060708},
        provisioned(),
        // storage-vm-nvme Requirement 20: direct drives.
        mb::CreateVm{.vm_id = vm_a,
                     .vcpus = sample_vcpus,
                     .memory_mib = sample_memory_mib,
                     .drives = {drive, drive2}},
        mb::DeviceReleased{.vm_id = vm_a, .device = drive, .reset = mb::ResetResult::ok},
        direct_sanitized(),
        direct_drive_event(),
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_body_round_trips, *boost::unit_test::timeout(unit_timeout_seconds)) {
    for (const auto& body : every_body()) {
        const auto msg = message(body);
        auto decoded = mb::decode_body(msg);
        BOOST_REQUIRE_MESSAGE(decoded.has_value(), "type " << std::to_underlying(mb::type_of(body))
                                                           << ": "
                                                           << mb::to_string(decoded.error()));
        BOOST_TEST((*decoded == body));
        BOOST_TEST((mb::encode_body(*decoded) ==
                    std::vector<std::byte>(msg.body_bytes().begin(), msg.body_bytes().end())));
    }
}

BOOST_AUTO_TEST_CASE(commands_and_events_classify,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(mb::is_command(mb::type_of(mb::AttachVolume{})));
    BOOST_TEST(mb::is_command(mb::type_of(mb::DeleteNetwork{})));
    BOOST_TEST(!mb::is_command(mb::type_of(mb::Response{})));
    BOOST_TEST(!mb::is_command(mb::type_of(mb::ScrubDone{})));
    BOOST_TEST(!mb::is_command(mb::type_of(mb::BootReleased{})));
}

// Pins the byte layout documented in mailbox.hpp, so a refactor of the
// encoder cannot silently change the wire protocol.
BOOST_AUTO_TEST_CASE(wire_layouts_are_fixed, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST((mb::encode_body(mb::DetachDevice{.vm_id = vm_b,
                                                 .device = nic,
                                                 .timeout_s = timeout_s,
                                                 .policy = mb::DetachPolicy::destroy_vm}) ==
                bytes_of(7, 0, 0, 0, 0, 0, 0, 0,  // vm_id
                         2, 1, 0x02, 0x01,        // slot, nic_vf, function 0x0102
                         30, 0,                   // timeout_s
                         2, 0)));                 // destroy_vm, rsvd
    BOOST_TEST((mb::encode_body(mb::BootReleased{.boot_epoch = 0x0102}) ==
                bytes_of(0x02, 0x01, 0, 0, 0, 0, 0, 0)));  // boot_epoch, little-endian
    BOOST_TEST((mb::encode_body(ok_response()) == bytes_of(9, 0, 0, 0, 0, 0, 0, 0,  // in_reply_to
                                                           0x10, 0x00,              // attach_device
                                                           1, 0)));                 // accepted
    BOOST_TEST((mb::encode_body(mb::HostFault{
                    .code = mb::FaultCode::device_lost, .slot = fault_slot, .detail = 1}) ==
                bytes_of(4, 0, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0)));
    BOOST_TEST((mb::encode_body(mb::CreateNetwork{.vni = vni}) == bytes_of(0xEF, 0xCD, 0xAB, 0)));
    BOOST_TEST((mb::encode_body(nic_attach()) == bytes_of(0x44, 0x44, 0x33, 0x33, 0x22, 0x22, 0x11,
                                                          0x11,                 // vm_id
                                                          2, 1, 0x02, 0x01,     // nic_vf 0x0102
                                                          0xEF, 0xCD, 0xAB, 0,  // vni
                                                          0x10, 0, 0, 0, 0, 0, 0, 0,  // nic_id
                                                          0x02, 0, 0, 0, 0, 0x10,     // mac
                                                          0, 0)));                    // rsvd
}

// A NIC attach carries its VPC, NIC ID and MAC (protocol v3), so helm can
// configure oar-net from the signed command alone; a GPU attach carries none.
BOOST_AUTO_TEST_CASE(nic_attach_fields, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto no_vni = nic_attach();
    no_vni.vni = 0;
    BOOST_TEST((decode_error(mb::Type::attach_device, mb::encode_body(no_vni)) ==
                BodyError::invalid_field));
    auto wide_vni = nic_attach();
    wide_vni.vni = mb::max_vni + 1;
    BOOST_TEST((decode_error(mb::Type::attach_device, mb::encode_body(wide_vni)) ==
                BodyError::invalid_field));
    auto no_nic_id = nic_attach();
    no_nic_id.nic_id = 0;
    BOOST_TEST((decode_error(mb::Type::attach_device, mb::encode_body(no_nic_id)) ==
                BodyError::invalid_field));
    expect_invalid(nic_attach(), attach_mac, multicast_mac);
    expect_invalid(nic_attach(), attach_mac, vendor_mac);
    expect_invalid(nic_attach(), attach_rsvd, nonzero);
    expect_invalid(nic_attach(), attach_rsvd + 1, nonzero);

    // ATTACH_VOLUME's interface: 1 to 4 when named, reserved bytes zero.
    const mb::AttachVolume named{.volume_id = volume,
                                 .vm_id = vm_a,
                                 .device = blk,
                                 .interface = mb::volume_interface_virtio_blk};
    expect_invalid(named, 20, std::byte{0});  // named means named
    expect_invalid(named, 20, std::byte{5});
    expect_invalid(named, 20, std::byte{0xff});
    expect_invalid(named, 21, nonzero);
    expect_invalid(named, 23, nonzero);

    const mb::AttachDevice gpu_attach{.vm_id = vm_a, .device = gpu};
    expect_invalid(gpu_attach, attach_vni, nonzero);
    expect_invalid(gpu_attach, attach_nic_id, nonzero);
    expect_invalid(gpu_attach, attach_mac, std::byte{0x02});
}

BOOST_AUTO_TEST_CASE(wrong_lengths_are_rejected, *boost::unit_test::timeout(unit_timeout_seconds)) {
    for (const auto& body : every_body()) {
        const auto type = mb::type_of(body);
        auto bytes = mb::encode_body(body);
        if (type == mb::Type::response) {
            continue;  // variable length: covered below
        }
        auto longer = bytes;
        longer.push_back(zero);
        BOOST_TEST((decode_error(type, longer) == BodyError::wrong_length));
        if (!bytes.empty()) {
            bytes.pop_back();
            BOOST_TEST((decode_error(type, bytes) == BodyError::wrong_length));
        }
    }
    auto short_response = mb::encode_body(ok_response());
    short_response.pop_back();
    BOOST_TEST((decode_error(mb::Type::response, short_response) == BodyError::wrong_length));
}

BOOST_AUTO_TEST_CASE(zero_identifiers_are_rejected,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::vector<mb::Body> bodies = {
        mb::VmStatus{},
        mb::AttachDevice{.device = nic, .vni = vni, .nic_id = nic_id, .mac = guest_mac},
        mb::DetachDevice{.device = nic, .timeout_s = timeout_s},
        mb::CreateVolume{.owner_vm = vm_a, .size_gib = volume_gib},
        mb::CreateVolume{.volume_id = volume, .size_gib = volume_gib},
        mb::DeleteVolume{},
        mb::AttachVolume{.vm_id = vm_a, .device = blk},
        mb::AttachVolume{.volume_id = volume, .device = blk},
        mb::DetachVolume{.vm_id = vm_a, .device = blk, .timeout_s = timeout_s},
        mb::RewrapVolume{.from_vm = vm_a, .to_vm = vm_b},
        mb::RewrapVolume{.volume_id = volume, .to_vm = vm_b},
        mb::RewrapVolume{.volume_id = volume, .from_vm = vm_a},
        mb::WithdrawDetach{.vm_id = vm_a, .device = blk},
        mb::WithdrawDetach{.volume_id = volume, .device = blk},
        mb::ConvertVolume{.owner_vm = vm_a, .network_volume_id = volume + 1},
        mb::ConvertVolume{.local_volume_id = volume, .network_volume_id = volume + 1},
        mb::ConvertVolume{.local_volume_id = volume, .owner_vm = vm_a},
        mb::CreateNetwork{},
        mb::DeleteNetwork{},
        mb::VmExited{},
        mb::DeviceReleased{.device = nic},
    };
    for (const auto& body : bodies) {
        BOOST_TEST(
            (decode_error(mb::type_of(body), mb::encode_body(body)) == BodyError::invalid_field));
    }
}

BOOST_AUTO_TEST_CASE(field_ranges_are_enforced, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto rejects = [](const mb::Body& body) {
        BOOST_TEST(
            (decode_error(mb::type_of(body), mb::encode_body(body)) == BodyError::invalid_field));
    };
    rejects(mb::CreateVolume{.volume_id = volume, .owner_vm = vm_a, .size_gib = 0});
    rejects(mb::CreateVolume{
        .volume_id = volume, .owner_vm = vm_a, .size_gib = mb::max_volume_gib + 1});
    rejects(mb::CreateNetwork{.vni = mb::max_vni + 1});
    rejects(mb::RewrapVolume{.volume_id = volume, .from_vm = vm_a, .to_vm = vm_a});
    rejects(mb::DetachDevice{.vm_id = vm_a, .device = nic, .timeout_s = 0});
    rejects(mb::DetachVolume{.volume_id = volume,
                             .vm_id = vm_a,
                             .device = blk,
                             .timeout_s = mb::max_detach_timeout_s + 1});
}

// CONVERT_VOLUME (block-volume-service task 23.2): 32 bytes, two distinct
// volumes, a known direction, reserved bytes zero.
BOOST_AUTO_TEST_CASE(convert_volume_fields, *boost::unit_test::timeout(unit_timeout_seconds)) {
    constexpr std::size_t direction_offset = 24;
    const auto bytes = mb::encode_body(convert());
    BOOST_REQUIRE(bytes.size() == 32U);
    BOOST_TEST((bytes[0] == std::byte{volume & 0xFFU}));
    BOOST_TEST((bytes[direction_offset] == std::byte{1}));
    BOOST_TEST((bytes[28] == std::byte{200}));  // mib_per_s, little-endian
    BOOST_TEST(mb::is_command(mb::Type::convert_volume));

    expect_invalid(convert(), direction_offset, zero);
    expect_invalid(convert(), direction_offset, std::byte{3});
    for (std::size_t off = direction_offset + 1; off < direction_offset + 4; ++off) {
        expect_invalid(convert(), off, nonzero);
    }
    auto same = convert();
    same.network_volume_id = same.local_volume_id;
    BOOST_TEST((decode_error(mb::Type::convert_volume, mb::encode_body(same)) ==
                BodyError::invalid_field));
}

// An image volume (oar-blk Requirement 8) is the 20-byte disk body plus
// its image source; the extra fields are checked like any other.
BOOST_AUTO_TEST_CASE(image_volume_fields, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto bytes = mb::encode_body(image_volume());
    BOOST_REQUIRE(bytes.size() == image_volume_body_len);
    const auto plain = mb::encode_body(
        mb::CreateVolume{.volume_id = volume, .owner_vm = vm_a, .size_gib = volume_gib});
    BOOST_TEST(std::ranges::equal(std::span(bytes).first(plain.size()), plain));
    BOOST_TEST((bytes[image_store_offset] == std::byte{image_store}));
    BOOST_TEST((bytes[image_store_offset + 1] == zero));
    BOOST_TEST((bytes[image_store_offset + 2] == zero));
    BOOST_TEST((bytes[image_store_offset + 3] == zero));
    BOOST_TEST((bytes[image_name_offset] == std::byte{0x01}));
    BOOST_TEST((bytes[image_name_offset + 1] == std::byte{0x5A}));

    expect_invalid(image_volume(), image_store_offset, zero);  // store 0 in the long shape
    expect_invalid(image_volume(), image_store_offset + 2, nonzero);
    expect_invalid(image_volume(), image_store_offset + 3, nonzero);
    auto no_name = bytes;
    std::fill(no_name.begin() + image_name_offset, no_name.end(), zero);
    BOOST_TEST((decode_error(mb::Type::create_volume, no_name) == BodyError::invalid_field));
    // The disk-volume range rules still apply to the long shape.
    auto no_size = image_volume();
    no_size.size_gib = 0;
    BOOST_TEST((decode_error(mb::Type::create_volume, mb::encode_body(no_size)) ==
                BodyError::invalid_field));
}

// Storage functions only move with their volume (and its key); GPU scrub
// reports only name GPU functions.
BOOST_AUTO_TEST_CASE(device_types_match_the_command,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto rejects = [](const mb::Body& body) {
        BOOST_TEST(
            (decode_error(mb::type_of(body), mb::encode_body(body)) == BodyError::invalid_field));
    };
    auto blk_attach = nic_attach();
    blk_attach.device = blk;
    rejects(blk_attach);
    rejects(mb::AttachDevice{.vm_id = vm_a, .device = blk});
    rejects(mb::DetachDevice{.vm_id = vm_a, .device = blk, .timeout_s = timeout_s});
    rejects(mb::AttachVolume{.volume_id = volume, .vm_id = vm_a, .device = nic});
    rejects(mb::DetachVolume{.volume_id = volume, .vm_id = vm_a, .device = gpu, .timeout_s = 1});
    rejects(mb::WithdrawDetach{.volume_id = volume, .vm_id = vm_a, .device = nic});
    rejects(mb::ScrubDone{.device = nic});
    rejects(mb::BootReleased{});  // boot epoch 0: no boot function was read

    expect_invalid(nic_attach(), after_vm_id + device_type_in_ref, zero);
    expect_invalid(nic_attach(), after_vm_id + device_type_in_ref, bad_device_type);
    expect_invalid(mb::DeviceReleased{.vm_id = vm_a, .device = nic},
                   after_vm_id + device_type_in_ref, bad_device_type);
}

BOOST_AUTO_TEST_CASE(policy_timeout_and_reserved_bytes,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const mb::DetachDevice dd{.vm_id = vm_a, .device = nic, .timeout_s = timeout_s};
    const std::size_t tail = after_vm_id;  // the *_in_tail offsets count from the device ref
    expect_invalid(dd, tail + policy_in_tail, zero);
    expect_invalid(dd, tail + policy_in_tail, bad_policy);
    // NICs and GPUs have no cooperative release.
    expect_invalid(dd, tail + policy_in_tail, wait_policy);
    expect_invalid(dd, tail + rsvd_in_tail, nonzero);

    const mb::DetachVolume dv{
        .volume_id = volume, .vm_id = vm_a, .device = blk, .timeout_s = timeout_s};
    const std::size_t vtail = after_two_ids;
    expect_invalid(dv, vtail + policy_in_tail, zero);
    expect_invalid(dv, vtail + policy_in_tail, bad_policy);
    expect_invalid(dv, vtail + rsvd_in_tail, nonzero);
    auto bytes = mb::encode_body(dv);
    bytes[vtail + timeout_in_tail] = std::byte{too_long_timeout};
    bytes[vtail + timeout_in_tail + 1] = std::byte{too_long_timeout_hi};
    BOOST_TEST((decode_error(mb::Type::detach_volume, bytes) == BodyError::invalid_field));
}

BOOST_AUTO_TEST_CASE(provisioned_names_a_boot_and_a_frame,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(!mb::is_command(mb::Type::provisioned));
    const auto bytes = mb::encode_body(provisioned());
    BOOST_REQUIRE(bytes.size() == mb::provisioned_body_len);
    BOOST_TEST((std::vector<std::byte>(bytes.begin(), bytes.begin() + 8) ==
                bytes_of(9, 0, 0, 0, 1, 0, 0, 0)));  // boot_epoch, little-endian
    BOOST_TEST((bytes[8] == std::byte{0xA0}));       // then the SHA-256
    // Epoch 0 is no boot, and an all-zero digest no frame.
    auto p = provisioned();
    p.boot_epoch = 0;
    BOOST_TEST(
        (decode_error(mb::Type::provisioned, mb::encode_body(p)) == BodyError::invalid_field));
    p = provisioned();
    p.sha256 = {};
    BOOST_TEST(
        (decode_error(mb::Type::provisioned, mb::encode_body(p)) == BodyError::invalid_field));
    BOOST_TEST((decode_error(mb::Type::provisioned, std::span{bytes}.first(39)) ==
                BodyError::wrong_length));
}

BOOST_AUTO_TEST_CASE(event_enums_and_reserved_bytes,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    constexpr std::size_t exit_reason = 12;
    constexpr std::size_t exit_rsvd = 13;
    const mb::VmExited exited{.vm_id = vm_a};
    expect_invalid(exited, exit_reason, zero);
    expect_invalid(exited, exit_reason, std::byte{4});
    expect_invalid(exited, exit_rsvd, nonzero);

    constexpr std::size_t reset = 12;
    constexpr std::size_t reset_rsvd = 13;
    const mb::DeviceReleased released{.vm_id = vm_a, .device = nic};
    expect_invalid(released, reset, std::byte{2});
    expect_invalid(released, reset_rsvd, nonzero);

    constexpr std::size_t fault_code_lo = 0;
    constexpr std::size_t fault_rsvd = 3;
    const mb::HostFault fault{};
    expect_invalid(fault, fault_code_lo, zero);
    expect_invalid(fault, fault_code_lo, std::byte{6});
    expect_invalid(fault, fault_rsvd, nonzero);

    constexpr std::size_t scrub_result = 4;
    constexpr std::size_t scrub_rsvd = 5;
    const mb::ScrubDone scrub{.device = gpu};
    expect_invalid(scrub, scrub_result, std::byte{2});
    expect_invalid(scrub, scrub_rsvd, nonzero);
}

BOOST_AUTO_TEST_CASE(response_rules, *boost::unit_test::timeout(unit_timeout_seconds)) {
    constexpr std::size_t command_lo = 8;
    constexpr std::size_t command_hi = 9;
    constexpr std::size_t status_lo = 10;

    // The command must be a known command type, not a response or event.
    expect_invalid(ok_response(), command_lo, std::byte{0xEE});
    auto resp = mb::encode_body(ok_response());
    resp[command_lo] = zero;
    resp[command_hi] = std::byte{0x01};  // 0x0100 = response
    BOOST_TEST((decode_error(mb::Type::response, resp) == BodyError::invalid_field));
    resp[command_hi] = std::byte{0x02};  // 0x0200 = vm_exited
    BOOST_TEST((decode_error(mb::Type::response, resp) == BodyError::invalid_field));

    expect_invalid(ok_response(), status_lo, std::byte{14});

    // A reply to a command that can never be built yet is still a reply.
    auto reserved = ok_response();
    reserved.command = mb::Type::gpu_vf_config;
    reserved.status = mb::Status::unsupported;
    BOOST_TEST(mb::decode_body(message(reserved)).has_value());

    // Payloads only on ok replies to the query commands.
    auto payload_on_error = ok_response();
    payload_on_error.command = mb::Type::vm_status;
    payload_on_error.status = mb::Status::unknown_vm;
    payload_on_error.payload_len = 1;
    BOOST_TEST((decode_error(mb::Type::response, mb::encode_body(payload_on_error)) ==
                BodyError::invalid_field));
    auto payload_on_attach = ok_response();
    payload_on_attach.status = mb::Status::ok;
    payload_on_attach.payload_len = 1;
    BOOST_TEST((decode_error(mb::Type::response, mb::encode_body(payload_on_attach)) ==
                BodyError::invalid_field));
}

BOOST_AUTO_TEST_CASE(gpu_vf_config_is_reserved, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST((decode_error(mb::Type::gpu_vf_config, {}) == BodyError::reserved_type));
    BOOST_TEST(
        (decode_error(mb::Type::gpu_vf_config, bytes_of(1, 2, 3)) == BodyError::reserved_type));
    BOOST_TEST(mb::to_string(BodyError::reserved_type) == std::string_view{"reserved_type"});
}

BOOST_AUTO_TEST_CASE(hand_built_message_with_unknown_type,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    constexpr std::uint16_t not_a_type = 0x7777;
    mb::Message msg;
    msg.header.type = static_cast<mb::Type>(not_a_type);
    BOOST_TEST((mb::decode_body(msg).error() == BodyError::wrong_type));
}

// bluefield2-control-card task 12: helm's census of hull's VMs.
BOOST_AUTO_TEST_CASE(vm_census_body_and_pages, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(mb::is_helm_command(mb::Type::vm_census));
    const mb::VmCensus census{.from_vm = 0x0102030405060708ULL};
    const auto bytes = mb::encode_body(census);
    BOOST_TEST(bytes.size() == mb::vm_census_body_len);
    mb::Message m;
    m.header = {.type = mb::Type::vm_census,
                .seq = 1,
                .body_len = static_cast<std::uint16_t>(bytes.size()),
                .key_id = mb::no_key_id,
                .server_id = 7};
    std::ranges::copy(bytes, m.body.begin());
    const auto body = mb::decode_body(m);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST((std::get<mb::VmCensus>(*body) == census));

    std::vector<mb::CensusVm> vms;
    for (std::uint64_t id = 10; id < 10 + mb::max_census_vms + 2; ++id) {
        vms.push_back({.vm_id = id, .vcpus = 2, .hugepages = 3});
    }
    const auto page = mb::census_page(vms, 11);
    BOOST_TEST(page.vms.size() == mb::max_census_vms);
    BOOST_TEST(page.more);
    BOOST_TEST(page.vms.front().vm_id == 11U);
    const auto payload = mb::encode_vm_census_page(page);
    BOOST_TEST(payload.size() <= mb::max_response_payload);
    BOOST_TEST((mb::decode_vm_census_page(payload, 11).value() == page));
    BOOST_TEST(!mb::census_page(vms, 13).more);
    // An entry below the request's start, a reserved byte, more with none.
    BOOST_TEST(!mb::decode_vm_census_page(payload, 12).has_value());
    auto bad = payload;
    bad[2] = std::byte{1};
    BOOST_TEST(!mb::decode_vm_census_page(bad, 11).has_value());
    bad = payload;
    bad[18] = std::byte{1};  // the first entry's reserved u16
    BOOST_TEST(!mb::decode_vm_census_page(bad, 11).has_value());
    BOOST_TEST(!mb::decode_vm_census_page(mb::encode_vm_census_page({.vms = {}, .more = true}), 0)
                    .has_value());
    bad = payload;
    bad.pop_back();
    BOOST_TEST(!mb::decode_vm_census_page(bad, 11).has_value());
    const auto empty = mb::encode_vm_census_page({});
    BOOST_TEST(mb::decode_vm_census_page(empty, 0).value().vms.empty());

    // An ok answer to it may carry the page.
    mb::Response rsp{.in_reply_to = 1, .command = mb::Type::vm_census, .status = mb::Status::ok};
    rsp.payload_len = static_cast<std::uint8_t>(payload.size());
    std::ranges::copy(payload, rsp.payload.begin());
    const auto rb = mb::encode_body(rsp);
    mb::Message r;
    r.header = {.type = mb::Type::response,
                .seq = 0,
                .body_len = static_cast<std::uint16_t>(rb.size()),
                .key_id = mb::no_key_id};
    std::ranges::copy(rb, r.body.begin());
    BOOST_TEST(mb::decode_body(r).has_value());
}

// storage-vm-nvme Requirement 20.2: only CREATE_VM names a direct drive,
// each once, at most max_vm_direct_drives; ATTACH and DETACH refuse it.
BOOST_AUTO_TEST_CASE(direct_drives_come_only_with_create_vm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto rejects = [](const mb::Body& body) {
        BOOST_TEST(
            (decode_error(mb::type_of(body), mb::encode_body(body)) == BodyError::invalid_field));
    };
    rejects(mb::AttachDevice{.vm_id = vm_a, .device = drive});
    rejects(mb::DetachDevice{.vm_id = vm_a, .device = drive, .timeout_s = timeout_s});
    rejects(mb::AttachVolume{.volume_id = volume, .vm_id = vm_a, .device = drive});
    rejects(mb::ScrubDone{.device = drive});
    const mb::CreateVm base{.vm_id = vm_a, .vcpus = sample_vcpus, .memory_mib = sample_memory_mib};
    auto twice = base;
    twice.drives = {drive, drive};
    rejects(twice);
    auto nic_drive = base;
    nic_drive.drives = {nic};
    rejects(nic_drive);
    auto many = base;
    for (std::uint16_t f = 0; f <= mb::max_vm_direct_drives; ++f) {
        many.drives.push_back({.slot = drive.slot, .type = drive.type, .function = f});
    }
    rejects(many);
    many.drives.pop_back();
    BOOST_TEST(mb::decode_body(message(many)).has_value());

    // The old 16-byte body (count 0) still decodes, and the count must
    // match the length.
    const auto old = mb::encode_body(base);
    BOOST_TEST(old.size() == 16U);
    BOOST_TEST(
        (std::get<mb::CreateVm>(*mb::decode_body(message(mb::Type::create_vm, old))) == base));
    auto one = base;
    one.drives = {drive};
    auto bytes = mb::encode_body(one);
    BOOST_TEST(bytes.size() == 20U);
    bytes[15] = std::byte{2};  // says two, carries one
    BOOST_TEST((decode_error(mb::Type::create_vm, bytes) == BodyError::wrong_length));
    bytes.resize(18);
    BOOST_TEST((decode_error(mb::Type::create_vm, bytes) == BodyError::wrong_length));
}

BOOST_AUTO_TEST_CASE(direct_drive_events, *boost::unit_test::timeout(unit_timeout_seconds)) {
    // A service VM's DRIVE_SANITIZED has no slot; a direct drive's has.
    auto service = direct_sanitized();
    service.service = 1;  // khold
    expect_invalid(service, 3, nonzero);
    service.slot = 0;
    BOOST_TEST(mb::decode_body(message(service)).has_value());
    // DIRECT_DRIVE: a known state, a zero reserved word, printable text.
    const auto e = direct_drive_event();
    BOOST_TEST(mb::encode_body(e).size() == mb::direct_drive_event_len);
    BOOST_TEST(!mb::is_command(mb::Type::direct_drive));
    expect_invalid(e, 1, zero);
    expect_invalid(e, 1, std::byte{5});
    expect_invalid(e, 4, nonzero);
    expect_invalid(e, 16, zero);                                     // serial
    expect_invalid(e, 16 + mb::drive_serial_size, std::byte{0x7F});  // firmware
    expect_invalid(e, mb::direct_drive_event_len - 1, zero);         // model
    // A non-printable in the text is '?' in the field.
    BOOST_TEST((e.model[5] == std::byte{'?'}));
}

// storage-vm-nvme task 17d: helm's logins of an iSCSI boot volume.
BOOST_AUTO_TEST_CASE(iscsi_boot_body, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(mb::is_helm_command(mb::Type::iscsi_boot));
    BOOST_TEST(mb::is_command(mb::Type::iscsi_boot));
    mb::IScsiBoot boot{.vm_id = 0x11, .volume_id = 0x51, .secret = {}, .peer_secret = {}};
    std::ranges::copy(std::string_view{"Abcdefgh12345678"}, boot.secret.begin());
    std::ranges::copy(std::string_view{"Zyxwvuts98765432"}, boot.peer_secret.begin());
    const auto bytes = mb::encode_body(boot);
    BOOST_REQUIRE(bytes.size() == mb::iscsi_boot_body_len);
    BOOST_TEST((bytes[0] == std::byte{0x11}));
    BOOST_TEST((bytes[8] == std::byte{0x51}));
    BOOST_TEST((bytes[16] == std::byte{'A'}));
    BOOST_TEST((bytes[47] == std::byte{'2'}));
    const auto decode = [](std::span<const std::byte> b) {
        mb::Message m;
        m.header = {.type = mb::Type::iscsi_boot,
                    .seq = 1,
                    .body_len = static_cast<std::uint16_t>(b.size()),
                    .key_id = mb::no_key_id,
                    .server_id = 7};
        std::ranges::copy(b, m.body.begin());
        return mb::decode_body(m);
    };
    const auto body = decode(bytes);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST((std::get<mb::IScsiBoot>(*body) == boot));
    BOOST_TEST((mb::type_of(*body) == mb::Type::iscsi_boot));

    const auto refused = [&](std::size_t at, std::byte value) {
        auto b = bytes;
        b[at] = value;
        const auto r = decode(b);
        BOOST_TEST_INFO("byte " << at);
        BOOST_TEST((!r && r.error() == mb::BodyError::invalid_field));
    };
    auto no_vm = bytes;
    std::fill_n(no_vm.begin(), 8, std::byte{0});
    BOOST_TEST(!decode(no_vm).has_value());
    auto no_volume = bytes;
    std::fill_n(no_volume.begin() + 8, 8, std::byte{0});
    BOOST_TEST(!decode(no_volume).has_value());
    refused(16, std::byte{'-'});  // outside [A-Za-z0-9]
    refused(31, std::byte{0});
    refused(32, std::byte{' '});
    refused(47, std::byte{0x7F});
    const std::span<const std::byte> all{bytes};
    const auto short_body = decode(all.first(bytes.size() - 1));
    BOOST_TEST((!short_body && short_body.error() == mb::BodyError::wrong_length));
}

// HELM_GROUP_STATUS (helm-kvm-guests task 5b): an event in the
// STANDING_CHUNK layout, carrying up to one whole helm_group_status body.
BOOST_AUTO_TEST_CASE(helm_group_status_pieces, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(!mb::is_command(mb::Type::helm_group_status));
    std::vector<std::byte> body(mb::max_helm_group_status_transfer);
    for (std::size_t i = 0; i < body.size(); ++i) {
        body[i] = static_cast<std::byte>(i);
    }
    const auto pieces = mb::helm_group_status_chunks(body);
    BOOST_REQUIRE(pieces.size() == 2U);
    BOOST_TEST(pieces[0].offset == 0U);
    BOOST_TEST(pieces[0].len == mb::max_standing_chunk);
    BOOST_TEST(pieces[1].offset == mb::max_standing_chunk);
    BOOST_TEST(pieces[1].len == body.size() - mb::max_standing_chunk);
    std::vector<std::byte> joined;
    for (const auto& p : pieces) {
        BOOST_TEST(p.total == body.size());
        const auto round = mb::decode_body(message(p));
        BOOST_REQUIRE(round.has_value());
        BOOST_TEST((std::get<mb::HelmGroupStatusChunk>(*round) == p));
        const auto bytes = p.chunk_bytes();
        joined.insert(joined.end(), bytes.begin(), bytes.end());
    }
    BOOST_TEST((joined == body));
    // A small body is one piece; an empty or oversized one none.
    BOOST_TEST(mb::helm_group_status_chunks(std::span{body}.first(56)).size() == 1U);
    BOOST_TEST(mb::helm_group_status_chunks({}).empty());
    body.push_back(std::byte{0});
    BOOST_TEST(mb::helm_group_status_chunks(body).empty());
    // A total above the largest body, a piece past the total, or a
    // non-zero reserved word is refused.
    auto big = pieces[0];
    big.total = mb::max_helm_group_status_transfer + 1;
    BOOST_TEST((decode_error(mb::Type::helm_group_status, mb::encode_body(big)) ==
                BodyError::invalid_field));
    auto past = pieces[1];
    past.total = past.offset;
    BOOST_TEST((decode_error(mb::Type::helm_group_status, mb::encode_body(past)) ==
                BodyError::invalid_field));
    auto bytes = mb::encode_body(pieces[1]);
    bytes[10] = std::byte{1};
    BOOST_TEST((decode_error(mb::Type::helm_group_status, bytes) == BodyError::invalid_field));
}
