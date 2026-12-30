// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 1: the storage VM's numbers and
// formats. The storage_vm image kind, the guest block interfaces and
// storage VM count in hardware_identity, the storage VM part of the
// capacity report, the interface in prepare_function and the storage
// target addresses. Layouts, rules both ways, strict decoding and the
// vectors.

#define BOOST_TEST_MODULE proto_storage_vm_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <variant>
#include <vector>

#include "helm/oar_protocol.hpp"
#include "oar/net/vswitch.hpp"
#include "proto/boot_image.hpp"
#include "proto/host_image.hpp"
#include "proto/report.hpp"
#include "proto/test_vectors.hpp"
#include "ed25519_test_support.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace vec = ak::proto::vectors;
namespace oar = ak::helm::oar;
using ak::helm::FunctionType;
using ak::test::from_hex;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;
using proto::GuestBlockInterface;
using proto::identity_text;

namespace {

constexpr std::uint64_t server = 7;
constexpr std::uint64_t vm = 0x51;
constexpr std::uint64_t volume = 0x1D0;
// hardware_identity's block_interfaces byte, after the three texts, the
// memory and CPU counts, flags, the counts, profile, key_custody and
// guest_flags.
constexpr std::size_t off_block_interfaces =
    proto::report_header_size + (3 * proto::identity_text_size) + 20;
// The capacity report's storage_vm byte and its storage VM part.
constexpr std::size_t off_storage_vm = proto::report_header_size + 1;
constexpr std::size_t off_vm_part = proto::report_header_size + proto::capacity_fixed_size;
// prepare_function's blk_fn interface byte.
constexpr std::size_t off_interface = oar::prepare_head_size + 20;

auto digest(std::uint8_t v) -> proto::ImageDigest {
    proto::ImageDigest d{};
    d.fill(std::byte{v});
    return d;
}

constexpr auto all_interfaces() -> std::uint8_t {
    return proto::block_interface_bit(GuestBlockInterface::virtio_blk) |
           proto::block_interface_bit(GuestBlockInterface::nvme) |
           proto::block_interface_bit(GuestBlockInterface::nvme_tcp) |
           proto::block_interface_bit(GuestBlockInterface::iscsi);
}

// Vector 34's identity: a cardless server with one storage VM, serving
// every interface.
auto identity() -> proto::HardwareIdentity {
    return {.ek_hash = digest(0xE9),
            .board_serial = identity_text("R640-9QK1"),
            .firmware = identity_text("helm 1.7.0"),
            .memory_bytes = 384ULL << 30,
            .cpu_count = 96,
            .flags =
                proto::identity_host_reported | proto::identity_secure_boot | proto::identity_iommu,
            .profile = proto::Profile::kvm,
            .slots = {},
            .drives = {},
            .cards = {},
            .key_custody = proto::KeyCustody::tpm,
            .guest_flags = 0,
            .block_interfaces = all_interfaces(),
            .storage_vms = 1};
}

// Vector 35's capacity: storage VM 1 with three vCPUs and two drives, one
// warning of its spare capacity.
auto capacity() -> proto::Capacity {
    return {.slot = 0,
            .link_mbps = 25000,
            .drives = {{.drive = 0,
                        .state = proto::DriveState::ok,
                        .critical_warning = 0,
                        .capacity_bytes = 4ULL << 40,
                        .allocated_bytes = 1ULL << 40,
                        .reserved_bytes = 0,
                        .read_iops = 900000,
                        .write_iops = 250000,
                        .read_mib_per_s = 6800,
                        .write_mib_per_s = 4000,
                        .replicas = 0},
                       {.drive = 1,
                        .state = proto::DriveState::warning,
                        .critical_warning = 0x01,
                        .capacity_bytes = 2ULL << 40,
                        .allocated_bytes = 0,
                        .reserved_bytes = 0,
                        .read_iops = 500000,
                        .write_iops = 120000,
                        .read_mib_per_s = 3200,
                        .write_mib_per_s = 1800,
                        .replicas = 0}},
            .storage_vm = proto::StorageVmCapacity{.number = 1,
                                                   .state = proto::StorageVmState::running,
                                                   .vcpus = 3,
                                                   .read_iops = 600000,
                                                   .write_iops = 200000,
                                                   .read_mib_per_s = 5000,
                                                   .write_mib_per_s = 2500}};
}

auto round_trip(const proto::ReportBody& body) -> proto::ReportBody {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    auto r = proto::decode_report(*b);
    BOOST_REQUIRE(r.has_value());
    return r->body;
}

auto encode_error(const proto::ReportBody& body) -> DecodeError {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

auto report_bytes(const proto::ReportBody& body) -> std::vector<std::byte> {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto decoded_error(std::span<const std::byte> report) -> DecodeError {
    auto r = proto::decode_report(report);
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

auto prepare(std::optional<GuestBlockInterface> interface) -> oar::PrepareFunction {
    return {.fn = 1,
            .type = FunctionType::blk_fn,
            .vm_id = vm,
            .config = oar::BlkConfig{
                .volume_id = volume, .attachment_id = 0, .generation = 0, .interface = interface}};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(numbers, *boost::unit_test::timeout(unit_timeout_seconds))

// The design's reservations, as re-checked against main (task 1).
BOOST_AUTO_TEST_CASE(are_pinned) {
    BOOST_TEST(static_cast<int>(proto::HostImageKind::storage_vm) == 7);
    BOOST_TEST(static_cast<int>(GuestBlockInterface::virtio_blk) == 1);
    BOOST_TEST(static_cast<int>(GuestBlockInterface::nvme) == 2);
    BOOST_TEST(static_cast<int>(GuestBlockInterface::nvme_tcp) == 3);
    BOOST_TEST(static_cast<int>(GuestBlockInterface::iscsi) == 4);
    // Requirement 20.6: bit 0x10 says the server can give a guest a whole
    // drive; it names no volume interface.
    BOOST_TEST(static_cast<int>(GuestBlockInterface::direct_drive) == 5);
    BOOST_TEST((all_interfaces() | proto::block_interface_bit(GuestBlockInterface::direct_drive)) ==
               proto::known_block_interfaces);
    BOOST_TEST(static_cast<int>(proto::StorageVmState::running) == 1);
    BOOST_TEST(static_cast<int>(proto::StorageVmState::draining) == 3);
    BOOST_TEST(proto::detail::known(proto::HostImageKind::storage_vm));
    BOOST_TEST(proto::detail::known(proto::HostImageKind::service_vm));  // hull-host-agent 12
    BOOST_TEST(static_cast<int>(proto::HostImageKind::service_vm) == 8);
    BOOST_TEST(!proto::detail::known(static_cast<proto::HostImageKind>(9)));
    BOOST_TEST(!proto::detail::known(static_cast<GuestBlockInterface>(5)));
    BOOST_TEST(proto::storage_vm_capacity_size == 20U);
    BOOST_TEST(proto::max_storage_vms == 8);
}

BOOST_AUTO_TEST_CASE(storage_target_is_beside_the_metadata_address) {
    namespace vs = ak::oar::net;
    BOOST_TEST((vs::storage_target_ipv4[0] == vs::metadata_ipv4[0]));
    BOOST_TEST((vs::storage_target_ipv4[1] == vs::metadata_ipv4[1]));
    BOOST_TEST((vs::storage_target_ipv4[2] == vs::metadata_ipv4[2]));
    BOOST_TEST((vs::storage_target_ipv4[3] == std::byte{252}));
    BOOST_TEST((vs::storage_target_ipv6 != vs::metadata_ipv6));
    BOOST_TEST(std::ranges::equal(std::span{vs::storage_target_ipv6}.first(14),
                                  std::span{vs::metadata_ipv6}.first(14)));
    BOOST_TEST(vs::storage_target_nvme_tcp_port == 4420);
    BOOST_TEST(vs::storage_target_iscsi_port == 3260);
}

BOOST_AUTO_TEST_CASE(storage_vm_images_are_assigned_like_helm_guest_images) {
    proto::HostImage h{.key_id = 1,
                       .image_version = 2,
                       .size = 64ULL << 20,
                       .kind = proto::HostImageKind::storage_vm,
                       .digest = digest(0x5A),
                       .signature = {}};
    auto b = proto::encode_host_image(h);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((proto::decode_host_image(*b).value().kind == proto::HostImageKind::storage_vm));
    // Task 6: helm takes storage VM images by boot_image and writes them
    // to the helm disk's boot slot.
    const proto::BootImage assignment{
        .key_id = 1, .server_id = server, .assignment_version = 1, .image = h, .signature = {}};
    const auto frame = proto::encode_boot_image(assignment);
    BOOST_REQUIRE(frame.has_value());
    BOOST_TEST(
        (proto::decode_boot_image(*frame).value().image.kind == proto::HostImageKind::storage_vm));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(identity_report, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(vector34_reproduces) {
    auto b = proto::encode_report({.server_id = server, .report_seq = 9, .body = identity()});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == from_hex(vec::report_hardware_identity34)));
    auto r = proto::decode_report(from_hex(vec::report_hardware_identity34));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((std::get<proto::HardwareIdentity>(r->body) == identity()));
}

BOOST_AUTO_TEST_CASE(reports_interfaces_and_placement) {
    auto h = identity();
    h.storage_vms = proto::max_storage_vms;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    // A software board alone: virtio-blk only, no storage VM.
    h.storage_vms = 0;
    h.block_interfaces = proto::block_interface_bit(GuestBlockInterface::virtio_blk);
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    // A helm from before the field reports none, which is virtio-blk only.
    h.block_interfaces = 0;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    // A BlueField-2 with a storage VM as its NVMe front end.
    h = identity();
    h.profile = proto::Profile::bluefield2;
    h.key_custody.reset();
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    // A BlueField-3 serves NVMe through SNAP with no storage VM.
    h.profile = proto::Profile::bluefield3;
    h.storage_vms = 0;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_refuses) {
    auto h = identity();
    h.block_interfaces = 0x20;  // no sixth interface
    BOOST_TEST((encode_error(h) == DecodeError::unknown_value));
    h = identity();
    h.storage_vms = proto::max_storage_vms + 1;
    BOOST_TEST((encode_error(h) == DecodeError::too_many_entries));
    // Emulated NVMe needs a storage VM, or SNAP on a BlueField-3.
    h = identity();
    h.storage_vms = 0;
    BOOST_TEST((encode_error(h) == DecodeError::bad_storage_vm));
    h.block_interfaces = proto::block_interface_bit(GuestBlockInterface::nvme_tcp);
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    // Storage VMs run on kvm and bluefield2 only.
    h = identity();
    h.profile = proto::Profile::backplane;
    h.key_custody.reset();
    BOOST_TEST((encode_error(h) == DecodeError::bad_storage_vm));
    h.profile = proto::Profile::bluefield3;
    BOOST_TEST((encode_error(h) == DecodeError::bad_storage_vm));

    const auto good = report_bytes(identity());
    auto b = good;
    b[off_block_interfaces] = std::byte{0x30};
    BOOST_TEST((decoded_error(b) == DecodeError::unknown_value));
    b = good;
    b[off_block_interfaces + 1] = std::byte{9};
    BOOST_TEST((decoded_error(b) == DecodeError::too_many_entries));
    b = good;
    b[off_block_interfaces + 1] = std::byte{0};
    BOOST_TEST((decoded_error(b) == DecodeError::bad_storage_vm));
    // The two bytes after are hull-host-agent's service_vms and split
    // (tests/proto_service_vm_test.cpp): three service VMs, or a split
    // with none, break their rules.
    b = good;
    b[off_block_interfaces + 2] = std::byte{3};
    BOOST_TEST((decoded_error(b) == DecodeError::bad_service_vm));
    b = good;
    b[off_block_interfaces + 3] = std::byte{1};
    BOOST_TEST((decoded_error(b) == DecodeError::bad_service_vm));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(capacity_report, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(vector35_reproduces) {
    auto b = proto::encode_report({.server_id = server, .report_seq = 9, .body = capacity()});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == from_hex(vec::report_capacity35)));
    auto r = proto::decode_report(from_hex(vec::report_capacity35));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((std::get<proto::Capacity>(r->body) == capacity()));
}

BOOST_AUTO_TEST_CASE(storage_vm_part_comes_and_goes_with_the_number) {
    auto c = capacity();
    BOOST_TEST(report_bytes(c).size() == proto::report_header_size + proto::capacity_fixed_size +
                                             proto::storage_vm_capacity_size +
                                             (2 * proto::capacity_entry_size));
    for (const auto state : {proto::StorageVmState::recovering, proto::StorageVmState::draining}) {
        c.storage_vm->state = state;
        BOOST_TEST((std::get<proto::Capacity>(round_trip(c)) == c));
    }
    c.storage_vm->number = proto::max_storage_vms;
    BOOST_TEST((std::get<proto::Capacity>(round_trip(c)) == c));
    // A khold or card role's report keeps its old layout.
    c.storage_vm.reset();
    const auto plain = report_bytes(c);
    BOOST_TEST(plain.size() == proto::report_header_size + proto::capacity_fixed_size +
                                   (2 * proto::capacity_entry_size));
    BOOST_TEST((plain[off_storage_vm] == std::byte{0}));
    BOOST_TEST((std::get<proto::Capacity>(round_trip(c)) == c));
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_refuses) {
    auto c = capacity();
    c.storage_vm->number = 0;
    BOOST_TEST((encode_error(c) == DecodeError::bad_storage_vm));
    c.storage_vm->number = proto::max_storage_vms + 1;
    BOOST_TEST((encode_error(c) == DecodeError::bad_storage_vm));
    c = capacity();
    c.storage_vm->vcpus = 0;
    BOOST_TEST((encode_error(c) == DecodeError::bad_storage_vm));
    c = capacity();
    c.storage_vm->state = static_cast<proto::StorageVmState>(4);
    BOOST_TEST((encode_error(c) == DecodeError::unknown_value));
    c = capacity();
    c.drives[1].critical_warning = 0x40;  // no such Critical Warning bit
    BOOST_TEST((encode_error(c) == DecodeError::unknown_value));

    const auto good = report_bytes(capacity());
    auto b = good;
    b[off_storage_vm] = std::byte{0};  // the part is still there: too long
    BOOST_TEST((decoded_error(b) == DecodeError::trailing_bytes));
    b = good;
    b[off_storage_vm] = std::byte{9};
    BOOST_TEST((decoded_error(b) == DecodeError::bad_storage_vm));
    b = good;
    b[off_vm_part + 1] = std::byte{0};  // no vCPUs
    BOOST_TEST((decoded_error(b) == DecodeError::bad_storage_vm));
    b = good;
    b[off_vm_part + 2] = std::byte{1};
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    // A drive's reserved bytes after its critical warning.
    const std::size_t drive = off_vm_part + proto::storage_vm_capacity_size;
    b = good;
    b[drive + 3] = std::byte{1};
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[drive + 2] = std::byte{0x80};
    BOOST_TEST((decoded_error(b) == DecodeError::unknown_value));
    // A storage VM number with its part cut off.
    auto plain = capacity();
    plain.storage_vm.reset();
    b = report_bytes(plain);
    b[off_storage_vm] = std::byte{1};
    BOOST_TEST((decoded_error(b) == DecodeError::truncated));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(prepare_function_interface, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(carries_the_interface) {
    for (const auto i : {GuestBlockInterface::virtio_blk, GuestBlockInterface::nvme,
                         GuestBlockInterface::nvme_tcp, GuestBlockInterface::iscsi}) {
        const auto p = prepare(i);
        auto b = oar::encode_prepare_function(p);
        BOOST_REQUIRE(b.has_value());
        BOOST_TEST((b->at(off_interface) == std::byte{static_cast<std::uint8_t>(i)}));
        const auto d = oar::decode_prepare_function(*b);
        BOOST_REQUIRE(d.has_value());
        BOOST_TEST((*d == p));
        BOOST_TEST((std::get<oar::BlkConfig>(d->config).guest_interface() == i));
    }
}

BOOST_AUTO_TEST_CASE(none_named_is_virtio_blk) {
    const auto p = prepare(std::nullopt);
    auto b = oar::encode_prepare_function(p);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((b->at(off_interface) == std::byte{0}));
    const auto d = oar::decode_prepare_function(*b);
    BOOST_REQUIRE(d.has_value());
    BOOST_TEST((*d == p));
    BOOST_TEST(
        (std::get<oar::BlkConfig>(d->config).guest_interface() == GuestBlockInterface::virtio_blk));
}

BOOST_AUTO_TEST_CASE(refuses_unknown_interfaces_and_reserved_bytes) {
    BOOST_TEST(
        (oar::encode_prepare_function(prepare(static_cast<GuestBlockInterface>(5))).error() ==
         oar::BodyError::unknown_enum));
    const auto good = oar::encode_prepare_function(prepare(GuestBlockInterface::nvme)).value();
    auto b = good;
    b[off_interface] = std::byte{5};
    BOOST_TEST((oar::decode_prepare_function(b).error() == oar::BodyError::unknown_enum));
    for (std::size_t off = off_interface + 1; off < good.size(); ++off) {
        b = good;
        b[off] = std::byte{1};
        BOOST_TEST((oar::decode_prepare_function(b).error() == oar::BodyError::reserved_not_zero));
    }
}

BOOST_AUTO_TEST_SUITE_END()
