// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/controller-interface/ task 5: harbor's test controller. Its
// signer must reproduce the published signing vectors and satisfy hull's
// verifier; its script parser must reject what hull would; and it must
// drive a real ControllerLink end to end.

#define BOOST_TEST_MODULE harbor_controller_test
#include <boost/test/unit_test.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <unistd.h>

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "ed25519_test_support.hpp"
#include "harbor/test_controller.hpp"
#include "helm/controller_link.hpp"
#include "helm/mailbox.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/bulk_fetch.hpp"
#include "proto/test_vectors.hpp"
#include "test_support.hpp"
#include "tls/role_identity.hpp"
#include "tls_test_support.hpp"

namespace harbor = ak::harbor;
namespace helm = ak::helm;
namespace hull = ak::hull;
namespace mb = ak::helm::mailbox;
namespace proto = ak::proto;
namespace tls = ak::tls;
namespace vectors = ak::proto::vectors;
using ak::test::from_hex;
using namespace std::chrono_literals;

namespace {

constexpr unsigned timeout_seconds = 60;
const std::string loopback = "127.0.0.1";

struct IgnoreSigpipe {
    IgnoreSigpipe() { (void)std::signal(SIGPIPE, SIG_IGN); }
};
const IgnoreSigpipe ignore_sigpipe;

auto signer_for(std::string_view secret_hex) -> harbor::Signer {
    const auto secret = ak::test::fixed_from_hex<harbor::ed25519_secret_size>(secret_hex);
    auto s = harbor::Signer::from_raw(secret);
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto verifier() -> hull::SignatureVerifier {
    const std::array keys{ak::test::controller_key(1, vectors::key1_public),
                          ak::test::controller_key(2, vectors::key2_public)};
    auto v = hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    return std::move(*v);
}

auto action(std::string_view line) -> harbor::Action {
    auto a = harbor::parse_line(line);
    BOOST_REQUIRE_MESSAGE(a.has_value(), std::string{line} + ": " + (a ? "" : a.error()));
    BOOST_REQUIRE(a->has_value());
    return **a;
}

auto parse_error(std::string_view line) -> std::string {
    auto a = harbor::parse_line(line);
    BOOST_REQUIRE_MESSAGE(!a.has_value(), std::string{line} + " parsed");
    return a.error();
}

auto body_of(std::string_view line) -> mb::Body {
    auto a = action(line);
    BOOST_REQUIRE(std::holds_alternative<harbor::SendCommand>(a));
    return std::get<harbor::SendCommand>(a).body;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(signer, *boost::unit_test::timeout(timeout_seconds))

BOOST_AUTO_TEST_CASE(reproduces_the_envelope_vector) {
    const auto s = signer_for(vectors::key1_secret);
    auto env =
        s.envelope(vectors::envelope1_server_id, vectors::envelope1_key_id, vectors::envelope1_seq,
                   mb::CreateVm{.vm_id = vectors::envelope1_vm_id,
                                .vcpus = vectors::envelope1_vcpus,
                                .memory_mib = vectors::envelope1_memory_mib,
                                .boot_mode = mb::BootMode::volume});
    BOOST_REQUIRE(env.has_value());
    BOOST_TEST((std::vector<std::byte>(env->begin(), env->end()) == from_hex(vectors::envelope1)));
}

BOOST_AUTO_TEST_CASE(reproduces_the_map_update_vector) {
    const auto s = signer_for(vectors::key1_secret);
    auto want = proto::decode_map_update(from_hex(vectors::map2));
    BOOST_REQUIRE(want.has_value());
    auto unsigned_update = *want;
    unsigned_update.signature = {};
    auto got = s.map_update(unsigned_update);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == from_hex(vectors::map2)));
}

BOOST_AUTO_TEST_CASE(every_command_verifies_under_hull) {
    const auto s = signer_for(vectors::key2_secret);
    const auto v = verifier();
    std::uint64_t seq = 1;
    for (const auto* line :
         {"list-vms", "vm-status 7", "create-vm 7 2 1024", "destroy-vm 7 persist",
          "attach-device 7 1 nic 0 0x55 0x10 02:00:00:00:00:10", "attach-device 7 3 gpu 1",
          "detach-device 7 1 nic 0 30 force", "create-volume 9 7 20", "delete-volume 9",
          "attach-volume 9 7 2 0", "detach-volume 9 7 2 0 30 destroy-vm", "rewrap-volume 9 7 8",
          "withdraw-detach 9 7 2 0", "convert-volume 9 7 10 to-network 100", "create-network 0x55",
          "delete-network 0x55"}) {
        auto env = s.envelope(7, 2, seq++, body_of(line));
        BOOST_REQUIRE_MESSAGE(env.has_value(), line);
        auto decoded = proto::decode_envelope(*env);
        BOOST_REQUIRE(decoded.has_value());
        BOOST_TEST(v.verify_slot(decoded->slot, 2).has_value(), line);
        BOOST_TEST(!v.verify_slot(decoded->slot, 1).has_value(), line);
        auto msg = mb::decode(decoded->slot);
        BOOST_REQUIRE(msg.has_value());
        BOOST_TEST(mb::decode_body(*msg).has_value(), line);
        BOOST_TEST(msg->header.server_id == 7U, line);
    }
}

BOOST_AUTO_TEST_CASE(boot_images_verify_under_both_keys) {
    const auto s = signer_for(vectors::key2_secret);
    const auto v = verifier();
    proto::BootImage b{.key_id = 2,
                       .server_id = 7,
                       .assignment_version = 4,
                       .image = {.key_id = 2,
                                 .image_version = 9,
                                 .size = 4096,
                                 .kind = proto::HostImageKind::hull,
                                 .digest = {},
                                 .signature = {}},
                       .signature = {}};
    b.image.digest.fill(std::byte{0x5a});
    auto frame = s.boot_image(b);
    BOOST_REQUIRE(frame.has_value());
    auto decoded = proto::decode_boot_image(*frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(decoded->assignment_version == 4U);
    BOOST_TEST(decoded->image.image_version == 9U);
    BOOST_TEST(v.verify(proto::boot_image_signed_bytes(*frame), decoded->signature, 2).has_value());
    BOOST_TEST(v.verify(proto::host_image_signed_bytes(proto::boot_image_descriptor(*frame)),
                        decoded->image.signature, 2)
                   .has_value());
    BOOST_TEST(
        !v.verify(proto::boot_image_signed_bytes(*frame), decoded->signature, 1).has_value());
    BOOST_TEST(!decoded->profile_sha256.has_value());

    // With a model profile (boot-image's PROFILE): boot_image v2, the
    // profile's digest under the assignment's signature.
    b.profile_sha256 = proto::ImageDigest{};
    b.profile_sha256->fill(std::byte{0x3c});
    auto v2 = s.boot_image(b);
    BOOST_REQUIRE(v2.has_value());
    BOOST_TEST(v2->size() == proto::boot_image_profile_size);
    auto with_profile = proto::decode_boot_image(*v2);
    BOOST_REQUIRE(with_profile.has_value());
    BOOST_TEST((with_profile->profile_sha256 == b.profile_sha256));
    BOOST_TEST(
        v.verify(proto::boot_image_signed_bytes(*v2), with_profile->signature, 2).has_value());
}

BOOST_AUTO_TEST_CASE(loads_a_pem_key_and_refuses_other_kinds) {
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ed{
        EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), &EVP_PKEY_free};
    BOOST_REQUIRE(ed != nullptr);
    const auto pem = ak::test::detail::to_pem(ed.get());
    auto s = harbor::Signer::from_pem(pem);
    BOOST_REQUIRE(s.has_value());
    const auto msg = ak::test::bytes_of(1, 2, 3);
    BOOST_TEST(s->sign(msg).has_value());

    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ec{EVP_EC_gen("P-256"),
                                                                 &EVP_PKEY_free};
    BOOST_TEST(!harbor::Signer::from_pem(ak::test::detail::to_pem(ec.get())).has_value());
    BOOST_TEST(!harbor::Signer::from_pem("garbage").has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(script, *boost::unit_test::timeout(timeout_seconds))

BOOST_AUTO_TEST_CASE(blank_lines_and_comments_are_nothing) {
    for (const auto* line : {"", "   ", "# a comment", "\t# indented"}) {
        auto a = harbor::parse_line(line);
        BOOST_REQUIRE(a.has_value());
        BOOST_TEST(!a->has_value());
    }
}

BOOST_AUTO_TEST_CASE(commands_parse_to_their_bodies) {
    BOOST_TEST(
        (body_of("create-vm 0x1001 4 8192  # boot from volume") ==
         mb::Body{mb::CreateVm{
             .vm_id = 0x1001, .vcpus = 4, .memory_mib = 8192, .boot_mode = mb::BootMode::volume}}));
    // Direct drives (storage-vm-nvme Requirement 20.2) come with CREATE_VM.
    BOOST_TEST((body_of("create-vm 1 1 1024 drive 6 0 drive 6 1") ==
                mb::Body{mb::CreateVm{
                    .vm_id = 1,
                    .vcpus = 1,
                    .memory_mib = 1024,
                    .boot_mode = mb::BootMode::volume,
                    .drives = {{.slot = 6, .type = mb::DeviceType::nvme_drive, .function = 0},
                               {.slot = 6, .type = mb::DeviceType::nvme_drive, .function = 1}}}}));
    BOOST_TEST((body_of("destroy-vm 7") == mb::Body{mb::DestroyVm{.vm_id = 7}}));
    BOOST_TEST((body_of("detach-device 7 3 gpu-vf 2 60 destroy-vm") ==
                mb::Body{mb::DetachDevice{
                    .vm_id = 7,
                    .device = {.slot = 3, .type = mb::DeviceType::gpu_vf, .function = 2},
                    .timeout_s = 60,
                    .policy = mb::DetachPolicy::destroy_vm}}));
    BOOST_TEST((body_of("attach-device 7 1 nic 2 0x55 0x10 02:00:00:00:00:10") ==
                mb::Body{mb::AttachDevice{
                    .vm_id = 7,
                    .device = {.slot = 1, .type = mb::DeviceType::nic_vf, .function = 2},
                    .vni = 0x55,
                    .nic_id = 0x10,
                    .mac = {std::byte{2}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
                            std::byte{0x10}}}}));
    BOOST_TEST((body_of("detach-volume 9 7 2 1 30 wait") ==
                mb::Body{mb::DetachVolume{
                    .volume_id = 9,
                    .vm_id = 7,
                    .device = {.slot = 2, .type = mb::DeviceType::blk_fn, .function = 1},
                    .timeout_s = 30,
                    .policy = mb::DetachPolicy::wait}}));
    BOOST_TEST((body_of("convert-volume 9 7 10 to-local 0") ==
                mb::Body{mb::ConvertVolume{.local_volume_id = 9,
                                           .owner_vm = 7,
                                           .network_volume_id = 10,
                                           .direction = mb::ConvertDirection::to_local,
                                           .mib_per_s = 0}}));
    BOOST_TEST(parse_error("convert-volume 9 7 10 sideways 0").find("direction") !=
               std::string::npos);
    BOOST_TEST((body_of("withdraw-detach 9 7 2 1") ==
                mb::Body{mb::WithdrawDetach{
                    .volume_id = 9,
                    .vm_id = 7,
                    .device = {.slot = 2, .type = mb::DeviceType::blk_fn, .function = 1}}}));
    BOOST_TEST((body_of("destroy-vm 7 persist") ==
                mb::Body{mb::DestroyVm{.vm_id = 7, .persist_volumes = true}}));
    {
        mb::CreateVolume image{.volume_id = 9, .owner_vm = 7, .size_gib = 4, .image_store = 3};
        for (std::size_t i = 0; i < image.image_name.size(); ++i) {
            image.image_name[i] = static_cast<std::byte>(0xA0 + i);
        }
        BOOST_TEST((body_of("create-volume 9 7 4 3 "
                            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf") ==
                    mb::Body{image}));
    }
    BOOST_TEST((body_of("attach-volume 9 7 2 1") ==
                mb::Body{mb::AttachVolume{
                    .volume_id = 9,
                    .vm_id = 7,
                    .device = {.slot = 2, .type = mb::DeviceType::blk_fn, .function = 1}}}));
    // The guest interface (harbor/kvm.sh latency attaches NVMe).
    BOOST_TEST((body_of("attach-volume 0x51 1 4 0 nvme") ==
                mb::Body{mb::AttachVolume{
                    .volume_id = 0x51,
                    .vm_id = 1,
                    .device = {.slot = 4, .type = mb::DeviceType::blk_fn, .function = 0},
                    .interface = mb::volume_interface_nvme}}));
    BOOST_TEST(parse_error("attach-volume 9 7 2 1 scsi").find("interface must be") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(map_updates_parse_and_sort) {
    auto a =
        action("map-update 5 2 0x11,02:00:00:00:00:11,10.0.0.2 0x10,02:00:00:00:00:10,fd00::1");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendMapUpdate>(a));
    const auto& m = std::get<harbor::SendMapUpdate>(a);
    BOOST_TEST(m.vni == 5U);
    BOOST_TEST(m.map_version == 2U);
    BOOST_REQUIRE(m.entries.size() == 2U);
    BOOST_TEST(m.entries[0].nic_id == 0x10U);
    BOOST_TEST(std::to_integer<int>(m.entries[0].owner_vtep[0]) == 0xFD);
    BOOST_TEST(std::to_integer<int>(m.entries[1].owner_vtep[10]) == 0xFF);  // IPv4-mapped
    BOOST_TEST(std::to_integer<int>(m.entries[1].owner_vtep[15]) == 2);
    BOOST_TEST(std::to_integer<int>(m.entries[1].mac[5]) == 0x11);
    BOOST_TEST(m.ipv4.empty());
    BOOST_TEST(m.ipv6.empty());

    // Guest addresses follow the VTEP, sorted into the frame's order.
    auto g = action(
        "map-update 5 3 0x11,02:00:00:00:00:11,fd00::2,10.0.0.9,fd12::11 "
        "0x10,02:00:00:00:00:10,fd00::1,10.0.0.8,10.0.0.7");
    const auto& gm = std::get<harbor::SendMapUpdate>(g);
    BOOST_REQUIRE(gm.ipv4.size() == 3U);
    BOOST_TEST(std::to_integer<int>(gm.ipv4[0].address[3]) == 7);
    BOOST_TEST(gm.ipv4[0].nic_id == 0x10U);
    BOOST_TEST(gm.ipv4[2].nic_id == 0x11U);
    BOOST_REQUIRE(gm.ipv6.size() == 1U);
    BOOST_TEST(gm.ipv6[0].nic_id == 0x11U);
    BOOST_TEST(std::to_integer<int>(gm.ipv6[0].address[1]) == 0x12);
    BOOST_TEST(gm.entries[0].source_dest_check);

    // `nocheck` turns a NIC's source/destination check off.
    auto n = action(
        "map-update 5 4 0x11,02:00:00:00:00:11,fd00::2,nocheck,10.0.0.9 "
        "0x10,02:00:00:00:00:10,fd00::1");
    const auto& nm = std::get<harbor::SendMapUpdate>(n);
    BOOST_REQUIRE(nm.entries.size() == 2U);
    BOOST_REQUIRE(nm.ipv4.size() == 1U);
    for (const auto& e : nm.entries) {
        BOOST_TEST(e.source_dest_check == (e.nic_id != 0x11U));
    }

    // `subnet=ID` names a NIC's subnet and `sg` enforces its security
    // groups (MapUpdate format v4); both default off.
    auto v = action(
        "map-update 5 5 0x11,02:00:00:00:00:11,fd00::2,subnet=0x5b01,sg,10.0.0.9 "
        "0x10,02:00:00:00:00:10,fd00::1");
    const auto& vm = std::get<harbor::SendMapUpdate>(v);
    BOOST_REQUIRE(vm.entries.size() == 2U);
    BOOST_TEST(vm.entries[0].subnet_id == 0U);
    BOOST_TEST(!vm.entries[0].security_groups_enforced);
    BOOST_TEST(vm.entries[1].subnet_id == 0x5B01U);
    BOOST_TEST(vm.entries[1].security_groups_enforced);
    BOOST_TEST(vm.entries[1].source_dest_check);
}

BOOST_AUTO_TEST_CASE(vpc_configs_parse_and_sort) {
    auto a = action(
        "vpc-config 100 4 gateway=02:00:00:00:ff:01 block=10.0.0.0/16 block=100.64.0.0/24 "
        "block6=2001:db8:1200::/56 subnet=0x12,10.0.2.0/24,2 "
        "subnet=0x11,10.0.1.0/24,2001:db8:1200:1::/64,1 table=2 table=1,main "
        "route=1,10.0.2.0/24,0x21 route=2,0.0.0.0/0,0x22 route=1,10.0.0.0/16,local "
        "dns=10.0.0.2 dns=2001:db8:1200::2 domain=ec2.internal lease=7200");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendVpcConfig>(a));
    const auto& c = std::get<harbor::SendVpcConfig>(a).config;
    BOOST_TEST(c.vni == 100U);
    BOOST_TEST(c.config_version == 4U);
    BOOST_TEST(std::to_integer<int>(c.gateway_mac[5]) == 1);
    BOOST_REQUIRE(c.ipv4_blocks.size() == 2U);
    BOOST_TEST(c.ipv4_blocks[0].length == 16U);
    BOOST_TEST(std::to_integer<int>(c.ipv4_blocks[1].prefix[0]) == 100);
    BOOST_REQUIRE(c.ipv6_block.has_value());
    BOOST_TEST(std::to_integer<int>((*c.ipv6_block)[4]) == 0x12);
    BOOST_REQUIRE(c.dns4.size() == 1U);
    BOOST_REQUIRE(c.dns6.size() == 1U);
    BOOST_TEST(c.domain == "ec2.internal");
    BOOST_TEST(c.lease_seconds == 7200U);
    // Subnets and tables sorted into the frame's order.
    BOOST_REQUIRE(c.subnets.size() == 2U);
    BOOST_TEST(c.subnets[0].subnet_id == 0x11U);
    BOOST_TEST(c.subnets[0].table == 1U);
    BOOST_TEST(c.subnets[0].ipv6_prefix.has_value());
    BOOST_TEST(!c.subnets[1].ipv6_prefix.has_value());
    BOOST_REQUIRE(c.tables.size() == 2U);
    BOOST_TEST(c.tables[0].table == 1U);
    BOOST_TEST(c.tables[0].main);
    BOOST_TEST(!c.tables[1].main);
    // Every table has a local route per block (one named, the rest added),
    // with its NIC routes in order.
    BOOST_REQUIRE(c.tables[0].routes.size() == 4U);
    BOOST_TEST((c.tables[0].routes[0].kind == proto::RouteKind::local));
    BOOST_TEST(c.tables[0].routes[1].target_nic == 0x21U);
    BOOST_TEST((c.tables[0].routes[2].kind == proto::RouteKind::local));
    BOOST_TEST((c.tables[0].routes[3].family == proto::RouteFamily::ipv6));
    BOOST_REQUIRE(c.tables[1].routes.size() == 4U);
    BOOST_TEST(c.tables[1].routes[0].target_nic == 0x22U);

    // The defaults, and mistakes the encoder would refuse, named at parse time.
    auto d = action(
        "vpc-config 100 1 gateway=02:00:00:00:ff:01 block=10.0.0.0/24 "
        "subnet=1,10.0.0.0/24,0 table=0,main");
    BOOST_TEST(std::get<harbor::SendVpcConfig>(d).config.lease_seconds == 3600U);
    BOOST_TEST(parse_error("vpc-config 100").find("want VNI") != std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 block=10.0.0.0/24 subnet=1,10.0.0.0/24,0 table=0,main")
                   .find("gateway") != std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 block=10.0.0.1/24 "
                           "subnet=1,10.0.0.0/24,0 table=0,main")
                   .find("VPC config") != std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 block=10.0.0.0/24 "
                           "subnet=1,10.0.0.0/24,0 table=0,main route=0,10.1.0.1/16,5")
                   .find("route") != std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 route=3,10.0.0.0/8,5")
                   .find("table") != std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 subnet=1,fd00::/64,0")
                   .find("IPv4") != std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 table=1,primary")
                   .find("N[,main]") != std::string::npos);
    BOOST_TEST(
        parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 block6=fd00::/64").find("/56") !=
        std::string::npos);
    BOOST_TEST(parse_error("vpc-config 100 1 gateway=02:00:00:00:ff:01 color=red")
                   .find("unknown option") != std::string::npos);
}

// vpc-internet-gateways design "Test controller and harbor": tunnel peers
// flagged edge, and edge-mapping snapshots and deltas.
BOOST_AUTO_TEST_CASE(edge_peers_and_mappings_parse) {
    const std::string key(64, 'a');
    auto t = action("tunnel-peers fd00::1 3 fd00::e1," + key + ",edge fd00::2," + key);
    BOOST_REQUIRE(std::holds_alternative<harbor::SendTunnelPeers>(t));
    const auto& peers = std::get<harbor::SendTunnelPeers>(t).peers;
    BOOST_REQUIRE(peers.size() == 2U);
    BOOST_TEST(!peers[0].edge);  // fd00::2 sorts first
    BOOST_TEST(peers[1].edge);

    auto s = action(
        "edge-mapping snapshot 0x5E01 1/3 41 pool=203.0.113.0/24 pool=2001:db8:ff00::/40 "
        "igw=100,0x7001 eigw=100,0x7002 addr=203.0.113.9,100,10.0.1.5,0x11,fd00::2 "
        "addr=203.0.113.10,100,10.0.1.10,0x7003 block=203.0.113.10:5120,100,0x7003,fd00::3 "
        "addr=2001:db8:1200:1::5,100,2001:db8:1200:1::5,0x11,fd00::2");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendEdgeMapping>(s));
    const auto& snap = std::get<harbor::SendEdgeMapping>(s).mapping;
    BOOST_TEST((snap.kind == proto::EdgeMappingKind::snapshot));
    BOOST_TEST(snap.snapshot_id == 0x5E01U);
    BOOST_TEST(snap.part == 1U);
    BOOST_TEST(snap.part_count == 3U);
    BOOST_TEST(snap.to_sequence == 41U);
    BOOST_REQUIRE(snap.entries.size() == 8U);
    BOOST_TEST(snap.entries[1].length == 40U);
    BOOST_TEST((snap.entries[3].kind == proto::EdgeEntryKind::egress_only_gateway));
    BOOST_TEST(snap.entries[4].id == 0x11U);
    BOOST_TEST(std::to_integer<int>(snap.entries[4].owner_vtep[15]) == 2);
    BOOST_TEST(proto::detail::all_zero(snap.entries[5].owner_vtep));
    BOOST_TEST(snap.entries[6].port == 5120U);
    BOOST_TEST(snap.entries[7].family == proto::edge_family_ipv6);

    auto d = action(
        "edge-mapping delta 42 44 -addr=203.0.113.9 -block=203.0.113.10:5120 -igw=100 "
        "-pool=203.0.113.0/24");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendEdgeMapping>(d));
    const auto& del = std::get<harbor::SendEdgeMapping>(d).mapping;
    BOOST_TEST(del.from_sequence == 42U);
    BOOST_TEST(del.to_sequence == 44U);
    BOOST_REQUIRE(del.entries.size() == 4U);
    BOOST_TEST((del.entries[0].op == proto::EdgeOp::remove));
    BOOST_TEST(del.entries[1].port == 5120U);

    BOOST_TEST(parse_error("edge-mapping delta 1").find("want snapshot") != std::string::npos);
    BOOST_TEST(parse_error("edge-mapping delta 2 1 igw=100,0x7001").find("edge mapping") !=
               std::string::npos);
    BOOST_TEST(parse_error("edge-mapping delta 1 1 tunnel=1").find("unknown entry kind") !=
               std::string::npos);
    BOOST_TEST(parse_error("edge-mapping delta 1 1 addr=203.0.113.9,100,fd00::5,0x11")
                   .find("one family") != std::string::npos);
    BOOST_TEST(parse_error("edge-mapping delta 1 1 block=203.0.113.10,100,1,fd00::1")
                   .find("PUBLIC:PORT") != std::string::npos);
    BOOST_TEST(parse_error("tunnel-peers fd00::1 3 fd00::2," + key + ",core").find("64 hex") !=
               std::string::npos);
}

// vpc-internet-gateways design "Test controller and harbor": gateway=ID,...
// beside gateway=MAC, and igw:/eigw:/nat: route targets.
BOOST_AUTO_TEST_CASE(vpc_config_gateways_parse) {
    auto a = action(
        "vpc-config 100 2 gateway=02:00:00:00:ff:01 block=10.0.0.0/16 "
        "block6=2001:db8:1200::/56 subnet=0x11,10.0.1.0/24,2001:db8:1200:1::/64,1 table=1,main "
        "gateway=0x7003,nat,0x11,10.0.1.10,10.0.1.11,blocks=1:4,0:9 gateway=0x7001,igw "
        "gateway=0x7002,eigw route=1,0.0.0.0/0,nat:0x7003 route=1,::/0,eigw:0x7002 "
        "route=1,203.0.113.0/24,igw:0x7001");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendVpcConfig>(a));
    const auto& c = std::get<harbor::SendVpcConfig>(a).config;
    BOOST_TEST(std::to_integer<int>(c.gateway_mac[5]) == 1);
    BOOST_REQUIRE(c.gateways.size() == 3U);
    BOOST_TEST(c.gateways[0].gateway_id == 0x7001U);
    BOOST_TEST((c.gateways[0].kind == proto::GatewayKind::igw));
    BOOST_TEST((c.gateways[1].kind == proto::GatewayKind::eigw));
    const auto& nat = c.gateways[2];
    BOOST_TEST((nat.kind == proto::GatewayKind::nat));
    BOOST_TEST(nat.subnet_id == 0x11U);
    BOOST_REQUIRE(nat.addresses.size() == 2U);
    BOOST_TEST(std::to_integer<int>(nat.addresses[1][3]) == 11);
    BOOST_REQUIRE(nat.blocks.size() == 2U);
    BOOST_TEST(nat.blocks[0].address_index == 0U);  // sorted
    BOOST_TEST(nat.blocks[0].block == 9U);
    BOOST_TEST(nat.blocks[1].block == 4U);
    const auto& routes = c.tables[0].routes;
    BOOST_REQUIRE(routes.size() == 5U);
    BOOST_TEST((routes[0].kind == proto::RouteKind::nat));
    BOOST_TEST(routes[0].target_nic == 0x7003U);
    BOOST_TEST((routes[2].kind == proto::RouteKind::igw));
    BOOST_TEST((routes[3].kind == proto::RouteKind::eigw));

    const std::string base =
        "vpc-config 100 1 gateway=02:00:00:00:ff:01 block=10.0.0.0/24 subnet=1,10.0.0.0/24,0 "
        "table=0,main ";
    BOOST_TEST(parse_error(base + "gateway=5,bridge").find("ID,igw|eigw") != std::string::npos);
    BOOST_TEST(parse_error(base + "gateway=5,nat,1,10.0.0.9,blocks=3").find("INDEX:BLOCK") !=
               std::string::npos);
    BOOST_TEST(parse_error(base + "gateway=5,nat,1,nowhere").find("NAT gateway address") !=
               std::string::npos);
    BOOST_TEST(parse_error(base + "route=0,0.0.0.0/0,igw:5").find("gateway") != std::string::npos);
    BOOST_TEST(parse_error(base + "gateway=5,nat,1,10.0.0.1").find("gateway") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(group_members_parse_and_sort) {
    auto a = action(
        "group-members 100 2 ff05::42=fd00::2 239.1.2.3=fd00::3,fd00::1 224.0.0.251=fd00::1");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendGroupMembers>(a));
    const auto& m = std::get<harbor::SendGroupMembers>(a).members;
    BOOST_TEST(m.vni == 100U);
    BOOST_TEST(m.members_version == 2U);
    BOOST_REQUIRE(m.groups.size() == 3U);
    // The frame's order: IPv4 before IPv6, then by address; VTEPs sorted.
    BOOST_TEST(std::to_integer<int>(m.groups[0].group[0]) == 224);
    BOOST_TEST(std::to_integer<int>(m.groups[1].group[0]) == 239);
    BOOST_TEST((m.groups[2].family == proto::RouteFamily::ipv6));
    BOOST_REQUIRE(m.groups[1].vteps.size() == 2U);
    BOOST_TEST(std::to_integer<int>(m.groups[1].vteps[0][15]) == 1);
    // No groups at all: every group unknown again.
    auto e = action("group-members 100 3");
    BOOST_TEST(std::get<harbor::SendGroupMembers>(e).members.groups.empty());

    BOOST_TEST(parse_error("group-members 100").find("want VNI") != std::string::npos);
    BOOST_TEST(parse_error("group-members 100 1 239.1.2.3").find("GROUP=VTEP") !=
               std::string::npos);
    BOOST_TEST(parse_error("group-members 100 1 10.0.0.1=fd00::1").find("group-members") !=
               std::string::npos);
    BOOST_TEST(parse_error("group-members 100 1 239.1.2.3=nowhere").find("VTEP") !=
               std::string::npos);
    BOOST_TEST(parse_error("group-members 100 1 239.1.2.3=fd00::1 239.1.2.3=fd00::2")
                   .find("group-members") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(security_policies_parse_and_sort) {
    auto a = action(
        "security-policy 100 2 group=0x5602 in=0x5601,tcp,8080,sg:0x5600 "
        "in=0x5601,icmp,8/any,10.0.0.0/16 in=0x5600,tcp,443,::/0 in=0x5600,tcp,80,0.0.0.0/0 "
        "out=0x5600,all,any,0.0.0.0/0 out=0x5601,udp,1000-2000,fd00::/8 "
        "out=0x5601,47,-,10.1.0.0/16 member=0x20,0x5600 member=0x10,0x5601,0x5600 "
        "track=0x10,3600,120,45,1000");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendSecurityPolicy>(a));
    const auto& p = std::get<harbor::SendSecurityPolicy>(a).policy;
    BOOST_TEST(p.vni == 100U);
    BOOST_TEST(p.policy_version == 2U);
    BOOST_REQUIRE(p.groups.size() == 3U);
    BOOST_TEST(p.groups[0].group_id == 0x5600U);
    BOOST_TEST(p.groups[2].group_id == 0x5602U);
    BOOST_TEST(p.groups[2].inbound.empty());
    // Rules in the frame's byte order: protocol first, then flags, family.
    const auto& web_in = p.groups[0].inbound;
    BOOST_REQUIRE(web_in.size() == 2U);
    BOOST_TEST(web_in[0].family == proto::security_family_ipv4);
    BOOST_TEST(web_in[0].from == 80U);
    BOOST_TEST(web_in[1].family == proto::security_family_ipv6);
    const auto& app_in = p.groups[1].inbound;
    BOOST_REQUIRE(app_in.size() == 2U);
    BOOST_TEST(app_in[0].protocol == proto::security_protocol_icmp);
    BOOST_TEST(app_in[0].from == 8U);
    BOOST_TEST(app_in[0].to == proto::security_icmp_any);
    BOOST_TEST(app_in[0].length == 16U);
    BOOST_TEST(app_in[1].peer_is_group());
    BOOST_TEST(app_in[1].peer_group() == 0x5600U);
    BOOST_TEST(p.groups[0].outbound[0].all_protocols());
    const auto& app_out = p.groups[1].outbound;
    BOOST_REQUIRE(app_out.size() == 2U);
    BOOST_TEST(app_out[0].protocol == proto::security_protocol_udp);
    BOOST_TEST(app_out[0].to == 2000U);
    BOOST_TEST(app_out[1].protocol == 47U);
    BOOST_REQUIRE(p.members.size() == 2U);
    BOOST_TEST(p.members[0].nic_id == 0x10U);
    BOOST_TEST((p.members[0].groups == std::vector<std::uint64_t>{0x5600, 0x5601}));
    BOOST_REQUIRE(p.tracking.size() == 1U);
    BOOST_TEST(p.tracking[0].max_flows == 1000U);
    // No groups at all is a valid (empty) policy.
    BOOST_TEST(std::get<harbor::SendSecurityPolicy>(action("security-policy 100 3"))
                   .policy.groups.empty());

    BOOST_TEST(parse_error("security-policy 100").find("want VNI") != std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 color=red").find("unknown option") !=
               std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 in=1,tcp,80").find("rule wants") !=
               std::string::npos);
    BOOST_TEST(
        parse_error("security-policy 100 1 in=1,tcp,90-80,0.0.0.0/0").find("security-policy") !=
        std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 in=1,icmp,8,::/0").find("security-policy") !=
               std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 in=1,all,80,0.0.0.0/0").find("no ports") !=
               std::string::npos);
    BOOST_TEST(
        parse_error("security-policy 100 1 in=1,tcp,80,10.0.0.1/8").find("security-policy") !=
        std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 member=5").find("security-policy") !=
               std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 track=5,10,120,45,0").find("security-policy") !=
               std::string::npos);
    BOOST_TEST(parse_error("security-policy 100 1 track=5,3600").find("track wants") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(group_policies_parse_in_both_versions) {
    auto d = std::get<harbor::SendGroupPolicy>(action("group-policy 100 1 drop"));
    BOOST_TEST((d.mode == proto::GroupMode::drop));
    BOOST_TEST(!d.per_subnet);
    auto m = std::get<harbor::SendGroupPolicy>(
        action("group-policy 100 2 multicast 100 200 65536 131072 4 8"));
    BOOST_TEST((m.mode == proto::GroupMode::multicast));
    BOOST_TEST(m.max_groups_per_nic == 8U);
    // Version 2: entries sorted by subnet; the group cap defaults to 0.
    auto s = std::get<harbor::SendGroupPolicy>(
        action("group-policy 100 3 subnets 9,10,20,4096,8192,2,5 7,100,200,65536,131072,4"));
    BOOST_TEST(s.per_subnet);
    BOOST_TEST((s.mode == proto::GroupMode::drop));
    BOOST_REQUIRE(s.subnets.size() == 2U);
    BOOST_TEST(s.subnets[0].subnet_id == 7U);
    BOOST_TEST(s.subnets[0].max_groups_per_nic == 0U);
    BOOST_TEST(s.subnets[1].subnet_id == 9U);
    BOOST_TEST(s.subnets[1].max_groups_per_nic == 5U);
    // No entries: every subnet in drop.
    BOOST_TEST(
        std::get<harbor::SendGroupPolicy>(action("group-policy 100 4 subnets")).subnets.empty());

    BOOST_TEST(parse_error("group-policy 100 1").find("drop|multicast|subnets") !=
               std::string::npos);
    BOOST_TEST(parse_error("group-policy 100 1 subnets 7,1,1,1").find("a subnet wants") !=
               std::string::npos);
    BOOST_TEST(parse_error("group-policy 100 1 subnets x,1,1,1,1,1").find("subnet id") !=
               std::string::npos);
    BOOST_TEST(parse_error("group-policy 100 1 subnets 0,1,1,1,1,1").find("group-policy") !=
               std::string::npos);
    BOOST_TEST(
        parse_error("group-policy 100 1 subnets 7,1,1,1,1,1 7,1,1,1,1,1").find("group-policy") !=
        std::string::npos);
    BOOST_TEST(parse_error("group-policy 100 1 subnets 7,0,1,1,1,1").find("group-policy") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(instance_metadata_parses_with_sample_defaults) {
    auto a = action(
        "instance-metadata 17 100 3 i-0123456789abcdef0 tokens=required hop=2 "
        "endpoint=disabled user-data=echo-hi device=1 launch=4 pending=1700000000 "
        "region=harbor-2 az=harbor-2b");
    BOOST_REQUIRE(std::holds_alternative<harbor::SendInstanceMetadata>(a));
    const auto& m = std::get<harbor::SendInstanceMetadata>(a).metadata;
    BOOST_TEST(m.nic_id == 17U);
    BOOST_TEST(m.vni == 100U);
    BOOST_TEST(m.metadata_version == 3U);
    BOOST_TEST(m.instance_id == "i-0123456789abcdef0");
    BOOST_TEST((m.http_tokens == proto::MetadataTokens::required));
    BOOST_TEST((m.http_endpoint == proto::MetadataEndpoint::disabled));
    BOOST_TEST(m.put_hop_limit == 2U);
    BOOST_TEST(m.device_index == 1U);
    BOOST_TEST(m.launch_index == 4U);
    BOOST_TEST(m.pending_time == 1'700'000'000U);
    BOOST_TEST(m.region == "harbor-2");
    BOOST_TEST(m.availability_zone == "harbor-2b");
    BOOST_TEST(m.user_data.size() == 7U);
    BOOST_TEST(m.vpc_id.starts_with("vpc-"));  // a sample default

    BOOST_TEST(parse_error("instance-metadata 17 100 3").find("want NIC") != std::string::npos);
    BOOST_TEST(parse_error("instance-metadata 17 100 3 x-1").find("instance-metadata") !=
               std::string::npos);
    BOOST_TEST(parse_error("instance-metadata 17 100 3 i-1 hop=0").find("instance-metadata") !=
               std::string::npos);
    BOOST_TEST(parse_error("instance-metadata 17 100 3 i-1 color=red").find("unknown option") !=
               std::string::npos);
    BOOST_TEST(parse_error("instance-metadata 17 100 3 i-1 tokens=maybe").find("unknown option") !=
               std::string::npos);

    // vpc-internet-gateways task 3: public IPv4 associations, sorted by
    // private address whatever order they were named in.
    auto p = action(
        "instance-metadata 17 100 4 i-1 assoc=10.0.0.6,198.51.100.9 assoc=10.0.0.5,203.0.113.7");
    const auto& pm = std::get<harbor::SendInstanceMetadata>(p).metadata;
    BOOST_REQUIRE(pm.associations.size() == 2U);
    BOOST_TEST(std::to_integer<int>(pm.associations[0].private_address[3]) == 5);
    BOOST_TEST(std::to_integer<int>(pm.associations[0].public_address[0]) == 203);
    BOOST_TEST(std::to_integer<int>(pm.associations[1].public_address[3]) == 9);
    BOOST_TEST(
        parse_error("instance-metadata 17 100 3 i-1 assoc=10.0.0.5").find("PRIVATE,PUBLIC") !=
        std::string::npos);
    BOOST_TEST(
        parse_error("instance-metadata 17 100 3 i-1 assoc=10.0.0.5,nope").find("PRIVATE,PUBLIC") !=
        std::string::npos);
    BOOST_TEST(parse_error("instance-metadata 17 100 3 i-1 assoc=10.0.0.5,203.0.113.7 "
                           "assoc=10.0.0.6,203.0.113.7")
                   .find("instance-metadata") != std::string::npos);  // a public twice
}

BOOST_AUTO_TEST_CASE(expectations_parse) {
    auto e = action("expect stale_sequence");
    BOOST_TEST((std::get<harbor::ExpectOutcome>(e).status == proto::CommandStatus::stale_sequence));
    auto ws = action("expect wrong_server");
    BOOST_TEST((std::get<harbor::ExpectOutcome>(ws).status == proto::CommandStatus::wrong_server));
    auto w = action("wait map_applied");
    BOOST_TEST((std::get<harbor::WaitReport>(w).kind == proto::ReportKind::map_applied));
    auto s = action("sleep 250");
    BOOST_TEST(std::get<harbor::SleepFor>(s).duration.count() == 250);
    auto f = action("wait-file /run/harbor/go");
    BOOST_TEST(std::get<harbor::WaitFile>(f).path == "/run/harbor/go");
}

BOOST_AUTO_TEST_CASE(frame_notices_parse) {
    auto a = action("frame-notice edge_mapping 3 0x10 /tmp/frame.bin");
    const auto& n = std::get<harbor::SendFrameNotice>(a);
    BOOST_TEST((n.kind == proto::FrameKind::edge_mapping));
    BOOST_TEST(n.scope == 3U);
    BOOST_TEST(n.sequence == 16U);
    BOOST_TEST(n.path == "/tmp/frame.bin");
    BOOST_TEST(parse_error("frame-notice vpc_stream 5 1").find("want KIND") != std::string::npos);
    BOOST_TEST(parse_error("frame-notice bogus 5 1 f").find("KIND is") != std::string::npos);
    BOOST_TEST(parse_error("frame-notice vpc_stream 5 0 f").find("non-zero") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(role_certificates_parse) {
    auto a = action("issue-role-certificate /tmp/ca.pem /tmp/ca.key 3600");
    const auto& r = std::get<harbor::IssueRoleCertificate>(a);
    BOOST_TEST(r.ca_path == "/tmp/ca.pem");
    BOOST_TEST(r.key_path == "/tmp/ca.key");
    BOOST_TEST(r.lifetime_s == 3600U);
    BOOST_TEST(
        std::get<harbor::IssueRoleCertificate>(action("issue-role-certificate a b")).lifetime_s ==
        86400U);
    BOOST_TEST(parse_error("issue-role-certificate a").find("want CA_PEM") != std::string::npos);
    BOOST_TEST(parse_error("issue-role-certificate a b 0").find("non-zero") != std::string::npos);
}

// What issue-role-certificate sends is what a storage role installs: the
// role's own checks (its key, its one server, its addresses, the storage
// CA) pass on the chain, and a CSR that is not one is refused.
BOOST_AUTO_TEST_CASE(signed_role_certificates_install_in_the_role) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("ak-harbor-role-cert-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    ak::test::TestCa ca{"harbor storage CA"};
    {
        std::ofstream{dir / "ca.pem"} << ca.cert_pem();
        std::ofstream{dir / "ca.key"} << ca.key_pem();
    }
    auto id = ak::tls::RoleIdentity::open({.key_path = dir / "role.key",
                                           .cert_path = dir / "role.pem",
                                           .ca_pem = ca.cert_pem(),
                                           .server_id = 7,
                                           .common_name = "khold",
                                           .addresses = {"10.0.3.15"}});
    BOOST_TEST_REQUIRE(id.has_value());
    const auto csr = id->request();
    auto chain =
        harbor::sign_role_csr(csr, (dir / "ca.pem").string(), (dir / "ca.key").string(), 86400, 5);
    BOOST_TEST_REQUIRE(chain.has_value());
    BOOST_TEST(id->install(*chain).has_value());
    BOOST_TEST(id->ready());
    const std::vector<std::byte> junk(16, std::byte{0x30});
    BOOST_TEST(
        !harbor::sign_role_csr(junk, (dir / "ca.pem").string(), (dir / "ca.key").string(), 86400, 6)
             .has_value());
    BOOST_TEST(!harbor::sign_role_csr(csr, (dir / "none.pem").string(), (dir / "ca.key").string(),
                                      86400, 7)
                    .has_value());
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(boot_images_parse) {
    auto a = action("boot-image 3 0x20 /tmp/hull.efi");
    const auto& b = std::get<harbor::SendBootImage>(a);
    BOOST_TEST(b.assignment_version == 3U);
    BOOST_TEST(b.image_version == 32U);
    BOOST_TEST(b.path == "/tmp/hull.efi");
    BOOST_TEST(parse_error("boot-image 3 1").find("want ASSIGNMENT") != std::string::npos);
    BOOST_TEST(parse_error("boot-image 0 1 f").find("non-zero") != std::string::npos);
    BOOST_TEST(parse_error("boot-image 1 0 f").find("non-zero") != std::string::npos);
    BOOST_TEST((b.kind == proto::HostImageKind::hull));
    BOOST_TEST(b.profile.empty());
    auto p = action("boot-image 4 1 /tmp/hull.efi /tmp/model.akmp");
    BOOST_TEST(std::get<harbor::SendBootImage>(p).profile == "/tmp/model.akmp");
    BOOST_TEST(parse_error("boot-image 4 1 a b c").find("[PROFILE]") != std::string::npos);
    auto c = action("card-image 2 5 /tmp/card.img");
    BOOST_TEST((std::get<harbor::SendBootImage>(c).kind == proto::HostImageKind::card));
    // A card image names no model profile (boot_image v2 is hull's only).
    BOOST_TEST(parse_error("card-image 2 5 /tmp/card.img /tmp/p").find("FILE") !=
               std::string::npos);
    BOOST_TEST(std::get<harbor::SendBootImage>(c).path == "/tmp/card.img");
    BOOST_TEST(parse_error("card-image 0 1 f").find("card-image: assignment") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(lifecycle_lines_parse) {
    auto p = std::get<harbor::SendPowerPolicy>(action("power-policy 4 0 /tmp/card.img"));
    BOOST_TEST(p.policy_version == 4U);
    BOOST_TEST(p.tier == 0U);
    BOOST_TEST(p.keep == "/tmp/card.img");
    BOOST_TEST(std::get<harbor::SendPowerPolicy>(action("power-policy 5 3")).keep.empty());
    BOOST_TEST(std::get<harbor::SendDecommission>(action("decommission 2")).seq == 2U);
    BOOST_TEST(std::holds_alternative<harbor::WaitReconnect>(action("wait-reconnect")));
    BOOST_TEST(parse_error("power-policy 4").find("want VERSION TIER") != std::string::npos);
    BOOST_TEST(parse_error("power-policy 0 1").find("non-zero") != std::string::npos);
    BOOST_TEST(parse_error("power-policy 1 4").find("tier is 0 to 3") != std::string::npos);
    BOOST_TEST(parse_error("decommission").find("want SEQ") != std::string::npos);
    BOOST_TEST(parse_error("decommission 0").find("non-zero") != std::string::npos);
    BOOST_TEST(parse_error("wait-reconnect now").find("takes nothing") != std::string::npos);
    // host-power (bluefield2-control-card task 12): the drain check.
    const auto off = std::get<harbor::SendHostPower>(action("host-power off"));
    BOOST_TEST((off.action == ak::proto::HostPowerAction::off));
    BOOST_TEST(!off.force);
    const auto forced = std::get<harbor::SendHostPower>(action("host-power cycle force"));
    BOOST_TEST((forced.action == ak::proto::HostPowerAction::cycle));
    BOOST_TEST(forced.force);
    BOOST_TEST((std::get<harbor::SendHostPower>(action("host-power hold")).action ==
                ak::proto::HostPowerAction::hold));
    for (const auto* bad :
         {"host-power", "host-power sleep", "host-power off now", "host-power off force again"}) {
        BOOST_TEST(parse_error(bad).find("want on|off|cycle|hold") != std::string::npos, bad);
    }
    // helm-group and wait-helm-group (helm-kvm-guests task 12).
    const auto grow = std::get<harbor::SendHelmGroup>(action("helm-group 2 3"));
    BOOST_TEST(grow.group_version == 2U);
    BOOST_TEST(grow.guests == 3U);
    BOOST_TEST(std::get<harbor::WaitHelmGroup>(action("wait-helm-group 1")).guests == 1U);
    for (const auto* bad : {"helm-group", "helm-group 1", "helm-group 1 2 3"}) {
        BOOST_TEST(parse_error(bad).find("want VERSION GUESTS") != std::string::npos, bad);
    }
    for (const auto* bad : {"helm-group 0 2", "helm-group 1 0", "helm-group 1 4"}) {
        BOOST_TEST(parse_error(bad).find("1 to 3 guests") != std::string::npos, bad);
    }
    BOOST_TEST(parse_error("wait-helm-group 4").find("1 to 3 guests") != std::string::npos);
    BOOST_TEST(parse_error("wait-helm-group").find("want GUESTS") != std::string::npos);
    // card-placement (task 12): the migration's record.
    const auto split = std::get<harbor::SendCardPlacement>(
        action("card-placement 2 split HARBOR-BF2-0 HARBOR-BF2-1"));
    BOOST_TEST(split.placement_version == 2U);
    BOOST_TEST((split.placement == ak::proto::CardPlacementKind::split));
    BOOST_TEST(split.control_serial == "HARBOR-BF2-0");
    BOOST_TEST(split.data_serial == "HARBOR-BF2-1");
    const auto back =
        std::get<harbor::SendCardPlacement>(action("card-placement 3 combined HARBOR-BF2-0"));
    BOOST_TEST((back.placement == ak::proto::CardPlacementKind::combined));
    BOOST_TEST(back.data_serial.empty());
    for (const auto* bad : {"card-placement", "card-placement 1 split A",
                            "card-placement 1 combined A B", "card-placement 1 both A"}) {
        BOOST_TEST(parse_error(bad).find("want VERSION combined") != std::string::npos, bad);
    }
    BOOST_TEST(parse_error("card-placement 0 combined A").find("non-zero") != std::string::npos);
    // service-vm-layout (hull-host-agent task 13e).
    const auto layout = std::get<harbor::SendServiceVmLayout>(action("service-vm-layout 4 /x"));
    BOOST_TEST(layout.generation == 4U);
    BOOST_TEST(layout.path == "/x");
    BOOST_TEST(parse_error("service-vm-layout 4").find("want GENERATION FILE") !=
               std::string::npos);
    BOOST_TEST(parse_error("service-vm-layout 0 /x").find("non-zero") != std::string::npos);
    BOOST_TEST(parse_error("card-placement 1 combined 0123456789012345678901234567890123")
                   .find("at most 32") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(mistakes_are_named) {
    BOOST_TEST(parse_error("launch 7").find("unknown action") != std::string::npos);
    BOOST_TEST(parse_error("create-vm 7 2").find("wrong number") != std::string::npos);
    BOOST_TEST(parse_error("create-vm x 2 1024").find("bad VM id") != std::string::npos);
    BOOST_TEST(parse_error("create-vm 7 2 1024 drive 6").find("wrong number") != std::string::npos);
    BOOST_TEST(parse_error("create-vm 7 2 1024 disk 6 0").find("want 'drive'") !=
               std::string::npos);
    BOOST_TEST(parse_error("vm-status 0x").find("bad VM id") != std::string::npos);
    BOOST_TEST(parse_error("attach-device 7 1 disk 0").find("device type") != std::string::npos);
    // A NIC needs its VPC, NIC ID and MAC; a GPU takes none.
    BOOST_TEST(parse_error("attach-device 7 1 nic 0").find("invalid command") != std::string::npos);
    BOOST_TEST(parse_error("attach-device 7 1 nic 0 0x55 0x10").find("wrong number") !=
               std::string::npos);
    BOOST_TEST(parse_error("attach-device 7 1 nic 0 0x55 0x10 01:00:00:00:00:10")
                   .find("invalid command") != std::string::npos);
    BOOST_TEST(parse_error("attach-device 7 1 nic 0 0x55 0x10 02:00").find("MAC") !=
               std::string::npos);
    BOOST_TEST(parse_error("attach-device 7 3 gpu 0 0x55 0x10 02:00:00:00:00:10")
                   .find("invalid command") != std::string::npos);
    BOOST_TEST(parse_error("destroy-vm 7 keep").find("persist") != std::string::npos);
    BOOST_TEST(parse_error("create-volume 9 7 4 3").find("wrong number") != std::string::npos);
    BOOST_TEST(parse_error("create-volume 9 7 4 3 a0a1").find("image name") != std::string::npos);
    // An image store with an all-zero name is refused before it is sent.
    BOOST_TEST(
        parse_error("create-volume 9 7 4 3 " + std::string(64, '0')).find("invalid command") !=
        std::string::npos);
    BOOST_TEST(parse_error("expect fine").find("unknown status") != std::string::npos);
    BOOST_TEST(parse_error("wait forever").find("unknown report kind") != std::string::npos);
    BOOST_TEST(parse_error("sleep").find("sleep: want MS") != std::string::npos);
    BOOST_TEST(parse_error("sleep soon").find("sleep MS") != std::string::npos);
    BOOST_TEST(parse_error("wait-file a b").find("wait-file: want PATH") != std::string::npos);
    BOOST_TEST(parse_error("map-update 5").find("map-update") != std::string::npos);
    BOOST_TEST(parse_error("map-update 5 1 0x10,02:00:00:00:00,fd00::1").find("MAC") !=
               std::string::npos);
    BOOST_TEST(parse_error("map-update 5 1 0x10,02:00:00:00:00:10,nowhere").find("VTEP") !=
               std::string::npos);
    BOOST_TEST(parse_error("map-update 5 1 0x10").find("NIC,MAC,VTEP") != std::string::npos);
    BOOST_TEST(parse_error("map-update 5 1 0x10,02:00:00:00:00:10,fd00::1,10.0.0.300")
                   .find("guest address") != std::string::npos);
    BOOST_TEST(
        parse_error("map-update 5 1 0x10,02:00:00:00:00:10,fd00::1,subnet=x").find("subnet id") !=
        std::string::npos);
    // Values hull's strict decoder refuses fail here, not as `malformed`.
    BOOST_TEST(parse_error("create-network 0").find("invalid command") != std::string::npos);
    BOOST_TEST(parse_error("create-network 0x1000000").find("invalid command") !=
               std::string::npos);
    BOOST_TEST(parse_error("detach-device 7 1 nic 0 0 force").find("invalid command") !=
               std::string::npos);
    BOOST_TEST(parse_error("create-vm 99999999999999999999 1 1").find("bad VM id") !=
               std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

// A helm stand-in behind a real ControllerLink: verifies each envelope
// the way hull will and reports the outcome; reports every mapping update
// as applied. It runs on the link's thread, where Boost.Test assertions
// are not safe, so it records problems for the test thread to check.
auto to_hex(std::span<const std::byte> bytes) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const auto b : bytes) {
        out += digits[std::to_integer<unsigned>(b) >> 4U];
        out += digits[std::to_integer<unsigned>(b) & 0xFU];
    }
    return out;
}

struct FakeHelm final : helm::ControllerSink {
    hull::SignatureVerifier verify = verifier();
    helm::ControllerLink* link = nullptr;
    std::atomic<std::uint64_t> last_seq{0};
    std::atomic<int> problems{0};
    std::mutex notices_mutex;
    std::vector<proto::FrameNotice> notices;  // guarded by notices_mutex

    auto on_frame_notice(const proto::FrameNotice& n) -> void override {
        const std::scoped_lock lock{notices_mutex};
        notices.push_back(n);
    }
    auto on_envelope(const proto::Envelope& env) -> void override {
        auto msg = mb::decode(env.slot);
        if (!msg) {
            ++problems;
            return;
        }
        auto status = proto::CommandStatus::ok;
        if (!verify.verify_slot(env.slot, msg->header.key_id)) {
            status = proto::CommandStatus::bad_signature;
        } else if (msg->header.seq <= last_seq) {
            status = proto::CommandStatus::stale_sequence;
        } else {
            last_seq = msg->header.seq;
        }
        (void)link->report(
            proto::CommandOutcome{.in_reply_to = msg->header.seq,
                                  .command = static_cast<std::uint16_t>(msg->header.type),
                                  .status = status,
                                  .payload = {}});
    }
    std::atomic<int> policies{0};
    std::atomic<int> decommissions{0};
    proto::ImageDigest kept{};  // written before policies is incremented
    auto on_power_policy(const proto::PowerPolicy& p, std::span<const std::byte> frame)
        -> void override {
        if (!verify.verify(proto::power_policy_signed_bytes(frame), p.signature, p.key_id)) {
            ++problems;
        }
        kept = p.keep_image;
        ++policies;
    }
    std::atomic<int> layouts{0};
    std::string layout_lines;  // written before layouts is incremented
    std::uint64_t layout_generation{0};
    auto on_service_vm_layout(const proto::ServiceVmLayout& l, std::span<const std::byte> frame)
        -> void override {
        if (!verify.verify(proto::service_vm_layout_signed_bytes(frame), l.signature, l.key_id) ||
            l.server_id != 7U) {
            ++problems;
        }
        layout_lines = l.layout;
        layout_generation = l.generation;
        ++layouts;
    }
    auto on_decommission(const proto::Decommission& d, std::span<const std::byte> frame)
        -> void override {
        if (!verify.verify(proto::host_lifecycle_signed_bytes(frame), d.signature, d.key_id) ||
            d.seq != 3U) {
            ++problems;
        }
        ++decommissions;
    }
    auto on_map_update(const proto::MapUpdate& u, std::span<const std::byte> frame)
        -> void override {
        const auto sig = std::span<const std::byte, 64>{frame.last<64>()};
        const auto ok = verify.verify(proto::map_update_signed_bytes(frame), sig, u.key_id);
        if (!ok) {
            ++problems;
        }
        (void)link->report(proto::MapApplied{.vni = u.vni, .map_version = u.map_version});
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(end_to_end, *boost::unit_test::timeout(timeout_seconds))

BOOST_AUTO_TEST_CASE(drives_a_controller_link) {
    ak::test::TestCa controller_ca{"kythira test CA"};
    ak::test::TestCa server_ca{"server CA"};
    const auto controller_cert = controller_ca.issue("controller", "IP:127.0.0.1");
    const auto helm_cert = server_ca.issue("server-7", "DNS:server-7");
    constexpr std::uint64_t server = 7;

    std::vector<std::string> printed;
    std::vector<std::string> reconnected;
    auto controller = harbor::TestController::create(
        {.tls = {.role = tls::Role::server,
                 .ca_pem = server_ca.cert_pem(),
                 .cert_pem = controller_cert.cert,
                 .key_pem = controller_cert.key,
                 .peer_name = "server-7"},
         .server_id = server,
         .key_id = 1,
         .timeout = 10s,
         .on_report = [&](const proto::Report& r) { printed.push_back(harbor::to_string(r)); },
         .on_reconnect = [&](const std::string& path) { reconnected.push_back(path); }},
        signer_for(vectors::key1_secret));
    BOOST_REQUIRE_MESSAGE(controller.has_value(),
                          (controller ? std::string{} : controller.error()));
    auto listener = tls::Listener::bind(loopback, 0);
    BOOST_REQUIRE(listener.has_value());

    FakeHelm fake;
    helm::ControllerSession session{server, 0xB007,
                                    [] {
                                        proto::Inventory inv;
                                        inv.boot_id = 1;
                                        inv.last_command_seq = 40;  // hull saw up to 40
                                        return inv;
                                    },
                                    fake};
    fake.last_seq = 40;
    auto link = helm::ControllerLink::create({.host = loopback,
                                              .port = listener->port(),
                                              .tls = {.role = tls::Role::client,
                                                      .ca_pem = controller_ca.cert_pem(),
                                                      .cert_pem = helm_cert.cert,
                                                      .key_pem = helm_cert.key,
                                                      .peer_name = loopback},
                                              .min_backoff = 20ms,
                                              .max_backoff = 100ms,
                                              .io_timeout = 5s},
                                             session);
    BOOST_REQUIRE(link.has_value());
    fake.link = link->get();
    std::jthread runner{[&](const std::stop_token& st) { (*link)->run(st); }};

    auto registered = controller->accept(*listener);
    BOOST_REQUIRE_MESSAGE(registered.has_value(),
                          (registered ? std::string{} : registered.error()));
    BOOST_TEST(controller->boot_id() == 0xB007U);
    BOOST_TEST(controller->next_seq() == 41U);  // resumes after hull's last

    for (const auto* line :
         {"create-network 5", "expect ok", "create-vm 0x1001 2 1024", "expect ok",
          "map-update 5 1 0x10,02:00:00:00:00:10,fd00::1", "wait map_applied"}) {
        auto ok = controller->run(action(line));
        BOOST_REQUIRE_MESSAGE(ok.has_value(), std::string{line} + ": " + (ok ? "" : ok.error()));
    }
    BOOST_TEST(fake.last_seq.load() == 42U);
    BOOST_TEST(fake.problems.load() == 0);
    // The last expect's outcome and round trip.
    BOOST_REQUIRE(controller->last_outcome().has_value());
    BOOST_TEST(controller->last_outcome()->seq == 42U);
    BOOST_TEST(controller->last_outcome()->round_trip.count() > 0);

    // sleep and wait-file keep the link served, and wait-file goes on
    // once its file appears.
    BOOST_REQUIRE(controller->run(action("sleep 50")).has_value());
    const auto go =
        std::filesystem::temp_directory_path() / ("ak-harbor-go-" + std::to_string(::getpid()));
    std::filesystem::remove(go);
    std::jthread toucher{[&go] {
        std::this_thread::sleep_for(300ms);
        std::ofstream{go} << "go\n";
    }};
    auto waited = controller->run(action("wait-file " + go.string()));
    BOOST_TEST_REQUIRE(waited.has_value(), (waited ? std::string{} : waited.error()));
    toucher.join();
    std::filesystem::remove(go);

    // power-policy signs a policy whose keep_image is the file's SHA-256
    // (of "go\n"); decommission signs its order.
    {
        std::ofstream{go} << "go\n";
    }
    auto policy = controller->run(action("power-policy 1 0 " + go.string()));
    BOOST_TEST_REQUIRE(policy.has_value(), (policy ? std::string{} : policy.error()));
    std::filesystem::remove(go);
    BOOST_TEST(!controller->run(action("power-policy 2 0 " + go.string())).has_value());
    BOOST_REQUIRE(controller->run(action("decommission 3")).has_value());
    // service-vm-layout (hull-host-agent task 13e): the file's lines, signed.
    const std::string lines = "service-vm khold cpus 2 mem 1024M drives d0 net port 0000:00:08.0\n";
    {
        std::ofstream{go} << lines;
    }
    auto layout = controller->run(action("service-vm-layout 2 " + go.string()));
    BOOST_TEST_REQUIRE(layout.has_value(), (layout ? std::string{} : layout.error()));
    {
        std::ofstream{go} << "not a layout line\x01";
    }
    BOOST_TEST(!controller->run(action("service-vm-layout 3 " + go.string())).has_value());
    std::filesystem::remove(go);
    BOOST_TEST(!controller->run(action("service-vm-layout 3 " + go.string())).has_value());
    for (int i = 0; i < 500 && (fake.policies.load() == 0 || fake.decommissions.load() == 0 ||
                                fake.layouts.load() == 0);
         ++i) {
        std::this_thread::sleep_for(10ms);
    }
    BOOST_TEST(fake.policies.load() == 1);
    BOOST_TEST(fake.decommissions.load() == 1);
    BOOST_TEST(fake.layouts.load() == 1);
    BOOST_TEST(fake.layout_generation == 2U);
    BOOST_TEST(fake.layout_lines == lines);
    // sha256("go\n")
    BOOST_TEST(to_hex(fake.kept) ==
               "c2fc355f2b52e01ea670dc8b27f1c8f3a268d68b4b399a0cf91544cb975792df");
    BOOST_TEST(fake.problems.load() == 0);

    // wait-reconnect: helm's link goes (its card rebooted) and a new one
    // registers.
    controller->set_listener(&*listener);
    std::jthread restarter{[&] {
        std::this_thread::sleep_for(200ms);
        runner.request_stop();
        runner.join();
        runner = std::jthread{[&](const std::stop_token& st) { (*link)->run(st); }};
    }};
    auto again = controller->run(action("wait-reconnect"));
    BOOST_TEST_REQUIRE(again.has_value(), (again ? std::string{} : again.error()));
    restarter.join();
    // Registered again: the sequence goes on from the controller's own.
    BOOST_TEST(controller->next_seq() == 43U);
    BOOST_TEST(controller->boot_id() == 0xB007U);

    // A drop during wait-file (helm reconnecting with a renewed
    // certificate, task 13e) is taken back and the wait goes on.
    std::filesystem::remove(go);
    std::jthread dropper{[&] {
        std::this_thread::sleep_for(200ms);
        runner.request_stop();
        runner.join();
        runner = std::jthread{[&](const std::stop_token& st) { (*link)->run(st); }};
        std::this_thread::sleep_for(1500ms);
        std::ofstream{go} << "go\n";
    }};
    auto through = controller->run(action("wait-file " + go.string()));
    BOOST_TEST_REQUIRE(through.has_value(), (through ? std::string{} : through.error()));
    dropper.join();
    std::filesystem::remove(go);
    BOOST_TEST(reconnected.size() == 1U);
    BOOST_TEST(reconnected.front() == go.string());
    BOOST_TEST(controller->next_seq() == 43U);

    // A wrong expectation fails with a message naming both statuses.
    auto wrong = controller->run(action("list-vms"));
    BOOST_REQUIRE(wrong.has_value());
    auto mismatch = controller->run(action("expect conflict"));
    BOOST_REQUIRE(!mismatch.has_value());
    BOOST_TEST(mismatch.error().find("got ok, wanted conflict") != std::string::npos);

    BOOST_TEST(printed.size() >= 4U);
    BOOST_TEST(printed.front().find("kind=inventory") != std::string::npos);

    // fleet-scale-networking task 12: frame-notice puts the frame in the
    // attached store and announces it; a role holding a certificate from
    // the server CA fetches exactly the announced bytes.
    auto store = harbor::FrameStore::create({.role = tls::Role::server,
                                             .ca_pem = server_ca.cert_pem(),
                                             .cert_pem = controller_cert.cert,
                                             .key_pem = controller_cert.key,
                                             .peer_name = {}},
                                            loopback, 0);
    BOOST_REQUIRE_MESSAGE(store.has_value(), (store ? std::string{} : store.error()));
    controller->set_frame_store(store->get());
    const auto path =
        (std::filesystem::temp_directory_path() / ("ak-frame-" + std::to_string(::getpid())))
            .string();
    std::vector<std::byte> frame(20'000);
    for (std::size_t i = 0; i < frame.size(); ++i) {
        frame[i] = static_cast<std::byte>(i % 251);
    }
    {
        std::ofstream out{path, std::ios::binary};
        out.write(reinterpret_cast<const char*>(frame.data()),
                  static_cast<std::streamsize>(frame.size()));
    }
    auto sent = controller->run(action("frame-notice vpc_stream 5 9 " + path));
    std::filesystem::remove(path);
    BOOST_REQUIRE_MESSAGE(sent.has_value(), (sent ? std::string{} : sent.error()));
    std::optional<proto::FrameNotice> got;
    for (int i = 0; i < 500 && !got; ++i) {
        {
            const std::scoped_lock lock{fake.notices_mutex};
            if (!fake.notices.empty()) {
                got = fake.notices.front();
            }
        }
        std::this_thread::sleep_for(10ms);
    }
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(got->vni_or_scope == 5U);
    BOOST_TEST(got->sequence_or_version == 9U);
    BOOST_TEST(got->size == frame.size());
    auto source = ak::oar::net::TlsFrameSource::create({.role = tls::Role::client,
                                                        .ca_pem = controller_ca.cert_pem(),
                                                        .cert_pem = helm_cert.cert,
                                                        .key_pem = helm_cert.key,
                                                        .peer_name = {}});
    BOOST_REQUIRE(source.has_value());
    ak::oar::net::BulkFetchConfig bulk;
    bulk.endpoints = {{.host = loopback, .port = (*store)->port()}};
    ak::oar::net::BulkFetcher fetcher{**source, bulk};
    const auto fetched = fetcher.fetch(*got);
    BOOST_TEST((fetched.outcome == ak::oar::net::FetchOutcome::fetched));
    BOOST_TEST((fetched.frame == frame));
    runner.request_stop();
}

BOOST_AUTO_TEST_CASE(refuses_bad_options) {
    ak::test::TestCa ca{"CA"};
    const auto cert = ca.issue("controller", "IP:127.0.0.1");
    const tls::Config cfg{.role = tls::Role::server,
                          .ca_pem = ca.cert_pem(),
                          .cert_pem = cert.cert,
                          .key_pem = cert.key,
                          .peer_name = ""};
    const auto opts = [](const tls::Config& c, std::uint64_t server, proto::KeyId key) {
        return harbor::ControllerOptions{.tls = c,
                                         .server_id = server,
                                         .key_id = key,
                                         .timeout = 1s,
                                         .on_report = {},
                                         .on_reconnect = {}};
    };
    BOOST_TEST(!harbor::TestController::create(opts(cfg, 0, 1), signer_for(vectors::key1_secret))
                    .has_value());
    BOOST_TEST(!harbor::TestController::create(opts(cfg, 1, 0), signer_for(vectors::key1_secret))
                    .has_value());
    auto bad = cfg;
    bad.key_pem = "nope";
    BOOST_TEST(!harbor::TestController::create(opts(bad, 1, 1), signer_for(vectors::key1_secret))
                    .has_value());
}

BOOST_AUTO_TEST_SUITE_END()
