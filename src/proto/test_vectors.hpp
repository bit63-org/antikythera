// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Signing test vectors for the controller wire formats. Any controller
// implementation (kythira's EC2 and khold modules) must reproduce these bytes exactly:
// encode the listed fields, sign with the listed RFC 8032 section 7.1 test
// key, and compare. Ed25519 is deterministic, so the signatures are fixed.
// tests/proto_vectors_test.cpp checks antikythera against them, including
// that hull accepts the envelope's slot.
//
// The keys are RFC 8032's published test keys and must never be compiled
// into a real host image.

#include <cstdint>
#include <string_view>

namespace ak::proto::vectors {

// RFC 8032 7.1 TEST 1 and TEST 2 key pairs (secret, public), hex.
inline constexpr std::string_view key1_secret =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
inline constexpr std::string_view key1_public =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
inline constexpr std::string_view key2_secret =
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
inline constexpr std::string_view key2_public =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

// Vector 1: an Envelope for server 7 holding a CREATE_VM command slot
// (mailbox v3, seq 1, key_id 1, server_id 7; body vm_id 0x1001, vcpus 4,
// memory_mib 8192, boot_mode volume) signed over slot bytes [0x00, 0xC0)
// with key 1.
inline constexpr std::uint64_t envelope1_server_id = 7;
inline constexpr std::uint16_t envelope1_key_id = 1;
inline constexpr std::uint64_t envelope1_seq = 1;
inline constexpr std::uint64_t envelope1_vm_id = 0x1001;
inline constexpr std::uint16_t envelope1_vcpus = 4;
inline constexpr std::uint32_t envelope1_memory_mib = 8192;
inline constexpr std::string_view envelope1 =
    "414b4556010001000700000000000000414b4d42030001000100000000000000100001000000000007000000"
    "0000000001100000000000000400002000000100000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000022f1660eee31a22542f5056f"
    "222ad4637d6fdc7cf632f3ac2bb0a97f5923fdc4a4be97819da48f126ce22ea886873d9f4f9f1bc84adf4824"
    "28ed660e90513303";
inline constexpr std::string_view envelope1_signature =
    "22f1660eee31a22542f5056f222ad4637d6fdc7cf632f3ac2bb0a97f5923fdc4a4be97819da48f126ce22ea8"
    "86873d9f4f9f1bc84adf482428ed660e90513303";

// Vector 2: a MapUpdate (format v4) for server 7, VNI 0xABCD, map_version
// 3, signed with key 1 (key_id 1), two entries:
//   NIC 0x10, MAC 02:00:00:00:00:10, owner VTEP fd00::1, subnet 0x5B01,
//             security groups enforced
//   NIC 0x11, MAC 02:00:00:00:00:11, owner VTEP fd00::2, subnet 0x5B02,
//             source/destination check off
// and guest addresses 10.0.0.16 (NIC 0x10), 10.0.0.17 (NIC 0x11) and
// fd12::10 (NIC 0x10).
inline constexpr std::uint64_t map2_server_id = 7;
inline constexpr std::uint16_t map2_key_id = 1;
inline constexpr std::uint32_t map2_vni = 0xABCD;
inline constexpr std::uint64_t map2_map_version = 3;
inline constexpr std::string_view map2 =
    "414b4d55040001000700000000000000cdab0000020002000300000000000000010000000000000010000000"
    "000000000200000000100200fd000000000000000000000000000001015b0000000000001100000000000000"
    "0200000000110100fd000000000000000000000000000002025b00000000000010000000000000000a000010"
    "0000000011000000000000000a000011000000001000000000000000fd120000000000000000000000000010"
    "484909ed0783dca932f8df7e245dcf3ad8357f5b33f5f465ea5ab5c83cef8e4f85e091cc42d69f32398de7db"
    "a665edd723565656938d9584a0948c4f068dd301";
inline constexpr std::string_view map2_signature =
    "484909ed0783dca932f8df7e245dcf3ad8357f5b33f5f465ea5ab5c83cef8e4f85e091cc42d69f32398de7db"
    "a665edd723565656938d9584a0948c4f068dd301";

// Vector 3: an empty MapUpdate (format v4) for server 7, VNI 1, map_version 1, signed
// with key 2 (key_id 2): a rotated key, and a VPC with no NICs left.
inline constexpr std::uint64_t map0_server_id = 7;
inline constexpr std::uint16_t map0_key_id = 2;
inline constexpr std::uint32_t map0_vni = 1;
inline constexpr std::uint64_t map0_map_version = 1;
inline constexpr std::string_view map0 =
    "414b4d550400020007000000000000000100000000000000010000000000000000000000000000002217709d"
    "c24cdcf470a0b2899522ebedbadd04ae094f1e4ea8bd91079a457f4ed92ffdb932a579373b61831698854ccb"
    "ca6f9f101bd0e88fd438f1729ec2c003";
inline constexpr std::string_view map0_signature =
    "2217709dc24cdcf470a0b2899522ebedbadd04ae094f1e4ea8bd91079a457f4ed92ffdb932a579373b618316"
    "98854ccbca6f9f101bd0e88fd438f1729ec2c003";

// Vector 4: a ReplicaConfig (format v1) for server 7, signed with key 1
// (key_id 1): volume 0x100 at epoch 9, lineage 0x1EE, 2^18 blocks of 4096
// bytes, flags multi_attach, QoS 3000 IOPS / 125 MiB/s (burst 16000 /
// 1000), lease 4000 ms, resync window 900 s, no source;
//   members  0x21 primary   fd00::21 port 7300 replica_gen 1
//            0x22 secondary fd00::22 port 7300 replica_gen 1
//   attachments 0xA1 on server 7 generation 2 rw
//               0xA2 on server 8 generation 1 rw
inline constexpr std::uint64_t rcfg4_server_id = 7;
inline constexpr std::uint16_t rcfg4_key_id = 1;
inline constexpr std::uint64_t rcfg4_volume_id = 0x100;
inline constexpr std::uint64_t rcfg4_epoch = 9;
inline constexpr std::string_view rcfg4 =
    "414b5243464700000100010002020000070000000000000000010000000000000900000000000000ee010000"
    "0000000000000400000000000010000001000000b80b00007d000000803e0000e8030000a00f000084030000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000002100000000000000fd000000000000000000000000000021841c0100010000002200000000000000"
    "fd000000000000000000000000000022841c020001000000a100000000000000070000000000000002000000"
    "01000000a20000000000000008000000000000000100000001000000059e3fd0723e3754a1c7a8b8a0c7db12"
    "36956a9c4c6ca3e116680db6db78258980c609423e73c08f7e7c2166eaac5b51ab6b22512e30c45a3dfc53f6"
    "d2713a0d";
inline constexpr std::string_view rcfg4_signature =
    "059e3fd0723e3754a1c7a8b8a0c7db1236956a9c4c6ca3e116680db6db78258980c609423e73c08f7e7c2166"
    "eaac5b51ab6b22512e30c45a3dfc53f6d2713a0d";

// Vector 5: a VolumeOp (format v1) for server 0x22, signed with key 2
// (key_id 2): snapshot_commit of cut 0xC07 with server 0x22 as uploader,
// volume 0x100, epoch 9, op_id 0x0B.
inline constexpr std::uint64_t vop5_server_id = 0x22;
inline constexpr std::uint16_t vop5_key_id = 2;
inline constexpr std::uint64_t vop5_volume_id = 0x100;
inline constexpr std::uint64_t vop5_epoch = 9;
inline constexpr std::uint64_t vop5_op_id = 0x0B;
inline constexpr std::uint64_t vop5_cut_id = 0xC07;
inline constexpr std::string_view vop5 =
    "414b564f010002002200000000000000000100000000000009000000000000000b0000000000000002000000"
    "00000000070c0000000000002200000000000000000000000000000000000000000000000000000000000000"
    "000000000000000020cb5073f3685e09b14ab126d8e2a9901ad23310e03c5dd751b7819d629a0a14094074ca"
    "9cd484d6e506f1650ccfc942a1c72d55992f059f6b5eb9dccfc6dd0d";
inline constexpr std::string_view vop5_signature =
    "20cb5073f3685e09b14ab126d8e2a9901ad23310e03c5dd751b7819d629a0a14094074ca9cd484d6e506f165"
    "0ccfc942a1c72d55992f059f6b5eb9dccfc6dd0d";

// Vectors 6 to 11: khold (kythira .kiro/specs/khold-block-service/). The
// hold wire version 2 frames and the reports are unsigned; they pin the
// layout, the header CRC32C and the payloads byte for byte.
//
// Vector 6: a VolumeLayout (format v1) for server 0x21, signed with key 1
// (key_id 1): volume 0x200 at epoch 3, lineage 0x2EE, 2^20 blocks of 4096
// bytes, stripe unit 1 MiB, commit rule all_in_sync, group skew 10 %, QoS
// 3000 IOPS / 125 MiB/s (burst 16000 / 1000), member deadline 1000 ms,
// election minimum 1000 ms, resync window 900 s, no flags, no mirror, no
// gateways; endpoints fd00::<server> port 7400;
//   group 0x5001: 0x21 data drive 0, 0x22 data drive 1, 0x23 witness drive 0
//   group 0x5002: 0x22 data drive 0, 0x23 data drive 1, 0x24 witness drive 0
//   attachment 0xA1 on server 7 generation 2 rw
inline constexpr std::uint64_t layout6_server_id = 0x21;
inline constexpr std::uint16_t layout6_key_id = 1;
inline constexpr std::uint64_t layout6_volume_id = 0x200;
inline constexpr std::uint64_t layout6_epoch = 3;
inline constexpr std::string_view layout6 =
    "414b564c415900000100010002000001210000000000000000020000000000000300000000000000ee020000"
    "000000000000100000000000001000000000100000000000010a0000b80b00007d000000803e0000e8030000"
    "e8030000e8030000840300000000000000000000000000000000000000000000015000000000000003000000"
    "000000002100000000000000fd000000000000000000000000000021e81c0100000000002200000000000000"
    "fd000000000000000000000000000022e81c0101000000002300000000000000fd0000000000000000000000"
    "00000023e81c020000000000025000000000000003000000000000002200000000000000fd00000000000000"
    "0000000000000022e81c0100000000002300000000000000fd000000000000000000000000000023e81c0101"
    "000000002400000000000000fd000000000000000000000000000024e81c020000000000a100000000000000"
    "0700000000000000020000000100000053f9be2f5b21570c923182a0188a0c9c3b98ebdf5ea68324fe92ba18"
    "543cb5bf0f9001c59e6b1a7f2d54f8d9ec429e2228618387c35509c74c34c27d8879ed0a";
inline constexpr std::string_view layout6_signature =
    "53f9be2f5b21570c923182a0188a0c9c3b98ebdf5ea68324fe92ba18543cb5bf0f9001c59e6b1a7f2d54f8d9"
    "ec429e2228618387c35509c74c34c27d8879ed0a";

// Vector 7: a hold v2 write request: request 77, volume 0x200, epoch 3,
// attachment 0xA1 generation 2, group 0x5001, term 4, one 512-byte block
// at LBA 0x1000 whose byte i is (i * 13 + 1) mod 256.
inline constexpr std::string_view hold_v2_write7 =
    "414b48570204000004020000000000004d0000000000000000020000000000000300000000000000a1000000"
    "0000000002000000010000000010000000000000015000000000000004000000000000000000000055f02a80"
    "da2a7083010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc"
    "091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b38"
    "45525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774"
    "818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0"
    "bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfec"
    "f90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b28"
    "35424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764"
    "717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0"
    "adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdc"
    "e9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b18"
    "25323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754"
    "616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4";

// Vector 8: a hold v2 redirect answering request 78 (status not_leader):
// volume 0x200, epoch 3, attachment 0xA1 generation 2, group 0x5001,
// responder term 5; leader server 0x22 at fd00::22 port 7400, term 5.
inline constexpr std::string_view hold_v2_redirect8 =
    "414b4857020e010028000000030000004e0000000000000000020000000000000300000000000000a1000000"
    "000000000200000000000000000000000000000001500000000000000500000000000000000000003ebcd961"
    "2200000000000000fd000000000000000000000000000022e81c0000000000000500000000000000";

// Vector 9: a hold v2 hello_ok answering request 1: volume 0x200, epoch 3,
// attachment 0xA1 generation 2, block size 4096, 2^20 blocks, stripe unit
// 1 MiB, stripe width 2.
inline constexpr std::string_view hold_v2_hello_ok9 =
    "414b4857020201001800000000000000010000000000000000020000000000000300000000000000a1000000"
    "0000000002000000000000000000000000000000000000000000000000000000000000000000000079b52a85"
    "001000000000000000001000000000000000100002000000";

// Vector 10: an unsigned group_status report (format v2) from server 0x21,
// report_seq 5: slot 3, one member: volume 0x200, group 0x5001, epoch 3,
// term 4, commit index 90, applied index 88, kind data, state leader, one
// lagging member, drive 0, 1 GiB allocated.
inline constexpr std::string_view report_group_status10 =
    "414b525002001100210000000000000005000000000000004800000000000000030001000000000000020000"
    "000000000150000000000000030000000000000004000000000000005a000000000000005800000000000000"
    "01010100000000000000004000000000";

// Vector 11: an unsigned group_fault report (format v2) from server 0x21,
// report_seq 6: volume 0x200, group 0x5001, epoch 3, term 4, suspect 0x22,
// kind lagging, slot 3, drive 0.
inline constexpr std::string_view report_group_fault11 =
    "414b525002001300210000000000000006000000000000003000000000000000000200000000000001500000"
    "000000000300000000000000040000000000000022000000000000000103000000000000";

// Vector 12: a VpcConfig (format v3, .kiro/specs/vpc-subnets-routing/ and
// .kiro/specs/vpc-internet-gateways/) for server 7, VNI 0xABCD,
// config_version 2, signed with key 1 (key_id 1): gateway MAC
// 02:00:00:00:ff:01, block 10.0.0.0/16, IPv6 block 2001:db8:1200::/56,
// DNS 10.0.0.2, domain ec2.internal, lease 3600 s;
//   subnet 0x5B01  10.0.1.0/24, 2001:db8:1200:1::/64, table 1
//   subnet 0x5B02  10.0.2.0/24, no IPv6,               table 2
//   table 1 (main)  0.0.0.0/0 -> igw 0x6001, local 10.0.0.0/16,
//                   10.0.2.0/24 -> NIC 0x11, ::/0 -> igw 0x6001,
//                   local 2001:db8:1200::/56
//   table 2         0.0.0.0/0 -> nat 0x6003, local 10.0.0.0/16,
//                   local 2001:db8:1200::/56
//   gateway 0x6001  igw
//   gateway 0x6003  nat in subnet 0x5B01, addresses 10.0.1.10 and
//                   10.0.1.11, blocks 0:5 and 1:0
// The generator is an independent Python encoder (struct.pack and the
// cryptography package's Ed25519), not this codec.
inline constexpr std::uint64_t vpc12_server_id = 7;
inline constexpr std::uint16_t vpc12_key_id = 1;
inline constexpr std::uint32_t vpc12_vni = 0xABCD;
inline constexpr std::uint64_t vpc12_config_version = 2;
inline constexpr std::uint64_t vpc12_igw = 0x6001;
inline constexpr std::uint64_t vpc12_nat = 0x6003;
inline constexpr std::string_view vpc12 =
    "414b5643030001000700000000000000cdab000001010100020000000000000002000000ff010c00100e0000"
    "02000200080002000000000020010db81200000000000000000000000a000000100000000a000002015b0000"
    "00000000010001180a00010020010db8120000010000000000000000025b000000000000020000180a000200"
    "0000000000000000000000000000000001000100050000000200000003000000016000000000000003040000"
    "0000000000000000000000000000000000000000000000000000000001041000000000000a00000000000000"
    "0000000000000000110000000000000002041800000000000a00020000000000000000000000000001600000"
    "0000000003060000000000000000000000000000000000000000000000000000000000000106380000000000"
    "20010db812000000000000000000000003600000000000000404000000000000000000000000000000000000"
    "00000000000000000000000001041000000000000a0000000000000000000000000000000000000000000000"
    "010638000000000020010db81200000000000000000000000160000000000000010000000000000000000000"
    "00000000036000000000000003020200015b000000000000000000000a00010a0a00010b000501006563322e"
    "696e7465726e616cce06c61da8307dd7330405c446812758186bc95bfe089d898e25439c05741043c5e03cdd"
    "af736b95f6d521175ab2c241669cd3099e14a9a473247b835c8cfe05";
inline constexpr std::string_view vpc12_signature =
    "ce06c61da8307dd7330405c446812758186bc95bfe089d898e25439c05741043c5e03cddaf736b95f6d52117"
    "5ab2c241669cd3099e14a9a473247b835c8cfe05";

// Vector 13: a PowerPolicy (.kiro/specs/cold-start/) for server 7,
// policy_version 4, time floor 1,795,000,000, tier 0, slot 2, tier delay
// 0 s, slot interval 5000 ms, jitter 2000 ms, keep_image 0xAB x 32, signed
// with key 1 (key_id 1).
inline constexpr std::uint64_t policy13_server_id = 7;
inline constexpr std::uint16_t policy13_key_id = 1;
inline constexpr std::uint64_t policy13_version = 4;
inline constexpr std::uint64_t policy13_time_floor = 1'795'000'000;
inline constexpr std::string_view policy13 =
    "414b50500100010007000000000000000400000000000000c086fd6a000000000000020000008813d0070000"
    "00000000abababababababababababababababababababababababababababababababab24ad06fb6fad4a1b"
    "cc9f1ba3503f5f47a59be3504f9cb4d872b48739f30047696d6ed92aabc2166e00f6f171b061becd1e51e849"
    "eb8864494724caa4860eeb0d";
inline constexpr std::string_view policy13_signature =
    "24ad06fb6fad4a1bcc9f1ba3503f5f47a59be3504f9cb4d872b48739f30047696d6ed92aabc2166e00f6f171"
    "b061becd1e51e849eb8864494724caa4860eeb0d";

// Vector 14: a StandingSet (.kiro/specs/cold-start/) for server 7,
// generation 5, time floor 1,795,000,000, signed with key 1 (key_id 1),
// one instance: vm 0x1001, manifest digest 0xD1 x 32, one CREATE_VM
// (vcpus 4, memory_mib 8192, boot_mode volume), no volumes, NIC 0x10 in
// VNI 0xABCD, and secret "hsm-share" (hpke_enc 0x33 x 32, 20 bytes of
// ciphertext 0x51).
inline constexpr std::uint64_t standing14_server_id = 7;
inline constexpr std::uint16_t standing14_key_id = 1;
inline constexpr std::uint64_t standing14_generation = 5;
inline constexpr std::uint64_t standing14_vm_id = 0x1001;
inline constexpr std::string_view standing14 =
    "414b53530100010007000000000000000500000000000000c086fd6a00000000010000000000000001100000"
    "00000000d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d10100010100000000"
    "01001000011000000000000004000020000001001000000000000000cdab0000000000000900140000000000"
    "333333333333333333333333333333333333333333333333333333333333333368736d2d7368617265515151"
    "5151515151515151515151515151515151c2a193267a6e96167e6240dbb27a67fe3634c41a72e94960f61e31"
    "4138ecb6fbaaa7db0e884e2df0c0f93dc68f0ceb00ac053e6a382cc0d7a508c1468e23d809";
inline constexpr std::string_view standing14_signature =
    "c2a193267a6e96167e6240dbb27a67fe3634c41a72e94960f61e314138ecb6fbaaa7db0e884e2df0c0f93dc6"
    "8f0ceb00ac053e6a382cc0d7a508c1468e23d809";

// Vector 15: an unsigned cold_start report (format v2) from server 7,
// report_seq 1: power returned at 1,795,000,100 by RTC, time floor
// 1,795,000,000, waited 1500 ms, booted from LKG, no flags or store
// faults, vm 0x1001 started on attempt 1.
inline constexpr std::string_view report_cold_start15 =
    "414b525002001b000700000000000000010000000000000030000000000000002487fd6a00000000c086fd6a"
    "00000000dc05000001000100000000000000000001100000000000000100010000000000";

// Vector 16: an unsigned boot_cache report (format v2) from server 7,
// report_seq 2: LKG image 0xAB x 32, no previous image, standing
// generation 5, policy version 4, 1 GiB of 2 GiB free.
inline constexpr std::string_view report_boot_cache16 =
    "414b525002001c00070000000000000002000000000000006000000000000000abababababababababababab"
    "abababababababababababababababababababab000000000000000000000000000000000000000000000000"
    "00000000000000000500000000000000040000000000000000000040000000000000008000000000";

// Vector 17: a HostPower (.kiro/specs/server-provisioning/) for server 7,
// seq 0x40, action cycle, force set, signed with key 1 (key_id 1).
inline constexpr std::uint64_t power17_server_id = 7;
inline constexpr std::uint16_t power17_key_id = 1;
inline constexpr std::uint64_t power17_seq = 0x40;
inline constexpr std::string_view power17 =
    "414b485001000100070000000000000040000000000000000301000000000000a5f71f0146dca6b324d6215d"
    "18355387e4d109eb04df883598906993eebd39f356ff768c16f721c893c93b24ba0f9071323fab770e19773b"
    "a18df9b00e19f20e";
inline constexpr std::string_view power17_signature =
    "a5f71f0146dca6b324d6215d18355387e4d109eb04df883598906993eebd39f356ff768c16f721c893c93b24"
    "ba0f9071323fab770e19773ba18df9b00e19f20e";

// Vector 18: a Decommission (.kiro/specs/server-provisioning/) for server
// 7, seq 0x41, signed with key 1 (key_id 1).
inline constexpr std::uint64_t decommission18_server_id = 7;
inline constexpr std::uint16_t decommission18_key_id = 1;
inline constexpr std::uint64_t decommission18_seq = 0x41;
inline constexpr std::string_view decommission18 =
    "414b4443010001000700000000000000410000000000000000000000000000003939b3b17b30ba6e482807eb"
    "f0e2cac095727b07ae0bc93bcb51dd0869376dd37f32db1bc3d27c6f3eb11fcecd0f1a0c91484c729384ae2f"
    "16528f0ea11c850b";
inline constexpr std::string_view decommission18_signature =
    "3939b3b17b30ba6e482807ebf0e2cac095727b07ae0bc93bcb51dd0869376dd37f32db1bc3d27c6f3eb11fce"
    "cd0f1a0c91484c729384ae2f16528f0ea11c850b";

// Vector 19: an unsigned hardware_identity report (format v2) from server
// 7, report_seq 3: EK hash 0xE7 x 32, board "AKB-0001", firmware
// "helm 1.4.2", 512 GiB, 64 CPUs, Secure Boot and IOMMU on as hull
// reported, profile backplane (dpu-profiles task 1); slot 1 network
// "OAR-N-11" ("oar-net 2.0"), slot 2 storage "OAR-S-22" ("hold 3.1") with
// drives "NVA" and "NVB" of 3840 GiB each.
inline constexpr std::string_view report_hardware_identity19 =
    "414b525002001900070000000000000003000000000000006801000000000000e7e7e7e7e7e7e7e7e7e7e7e7"
    "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7414b422d3030303100000000000000000000000000000000"
    "000000000000000068656c6d20312e342e320000000000000000000000000000000000000000000000000000"
    "800000004000000007020200020000000000000001010000000000004f41522d4e2d31310000000000000000"
    "000000000000000000000000000000006f61722d6e657420322e300000000000000000000000000000000000"
    "0000000002020000000000004f41522d532d3232000000000000000000000000000000000000000000000000"
    "686f6c6420332e31000000000000000000000000000000000000000000000000020000000000000000000000"
    "c00300004e564100000000000000000000000000000000000000000000000000000000000200000000000000"
    "00000000c00300004e56420000000000000000000000000000000000000000000000000000000000";

// Vector 20: an unsigned decommission_progress report (format v2) from
// server 7, report_seq 4: step media, drive "NVA" in slot 2 sanitized with
// crypto erase.
inline constexpr std::string_view report_decommission_progress20 =
    "414b525002001a0007000000000000000400000000000000280000000000000002010200000000004e564100"
    "00000000000000000000000000000000000000000000000000000000";

// Vector 21: a HostImage descriptor (.kiro/specs/server-provisioning/)
// for a hull UKI: image_version 12, 48 MiB, digest 0xC4 x 32, signed with
// key 1 (key_id 1).
inline constexpr std::uint16_t host_image21_key_id = 1;
inline constexpr std::uint64_t host_image21_version = 12;
inline constexpr std::uint64_t host_image21_size = std::uint64_t{48} << 20;
inline constexpr std::string_view host_image21 =
    "414b4849010001000c0000000000000000000003000000000100000000000000c4c4c4c4c4c4c4c4c4c4c4c4"
    "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4505fd85ff32b1876af956e0a2aa0c85c0599bf59f74fe947"
    "7fe4d5ebe16be58711fc5452a4bb37d9a7883bce19371599a7607d84a2bc7cece0edcd1e8bf52c0e";
inline constexpr std::string_view host_image21_signature =
    "505fd85ff32b1876af956e0a2aa0c85c0599bf59f74fe9477fe4d5ebe16be58711fc5452a4bb37d9a7883bce"
    "19371599a7607d84a2bc7cece0edcd1e8bf52c0e";

// Vector 22: a BootImage (link type 25) assigning vector 21's image to
// server 7, assignment_version 3, signed by the controller with key 1
// (key_id 1).
inline constexpr std::uint64_t boot_image22_server_id = 7;
inline constexpr std::uint16_t boot_image22_key_id = 1;
inline constexpr std::uint64_t boot_image22_assignment_version = 3;
inline constexpr std::string_view boot_image22 =
    "414b424901000100070000000000000003000000000000000000000000000000414b4849010001000c000000"
    "0000000000000003000000000100000000000000c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"
    "c4c4c4c4c4c4c4c4505fd85ff32b1876af956e0a2aa0c85c0599bf59f74fe9477fe4d5ebe16be58711fc5452"
    "a4bb37d9a7883bce19371599a7607d84a2bc7cece0edcd1e8bf52c0e09ddac69cd5d8304fa1b38f62e9c1c49"
    "276d0c012336c68278c098e837670ea14c7090f93de317870505723e1197fdbc777abcbc739b368c6e6374b1"
    "c4c32b07";
inline constexpr std::string_view boot_image22_signature =
    "09ddac69cd5d8304fa1b38f62e9c1c49276d0c012336c68278c098e837670ea14c7090f93de317870505723e"
    "1197fdbc777abcbc739b368c6e6374b1c4c32b07";

// Vector 23: a SecurityPolicy (.kiro/specs/vpc-security-groups/) for
// server 7, VNI 0xABCD, policy_version 2, signed with key 1 (key_id 1):
//   group 0x5600  in  TCP 80 from 0.0.0.0/0, TCP 443 from ::/0
//                 out all protocols to 0.0.0.0/0
//   group 0x5601  in  ICMP echo request (type 8, any code) from 10.0.0.0/16,
//                     TCP 8080 from group 0x5600
//   members  NIC 0x10 in 0x5600 and 0x5601, NIC 0x11 in 0x5601,
//            NIC 0x20 in 0x5600
//   tracking NIC 0x10: TCP established 3600 s, UDP stream 120 s,
//            UDP 45 s, at most 1000 flows
inline constexpr std::uint64_t sp23_server_id = 7;
inline constexpr std::uint16_t sp23_key_id = 1;
inline constexpr std::uint32_t sp23_vni = 0xABCD;
inline constexpr std::uint64_t sp23_policy_version = 2;
inline constexpr std::string_view sp23 =
    "414b5350010001000700000000000000cdab0000020001000200000000000000050003000400000000560000"
    "0000000002000100000000000156000000000000020000000000000006000400500050000000000000000000"
    "0000000000000000000000000000000006000600bb01bb010000000000000000000000000000000000000000"
    "000000000001040000000000000000000000000000000000000000000000000000000000010004100800ffff"
    "00000000000000000a00000000000000000000000000000006020000901f901f000000000000000000560000"
    "0000000000000000000000001000000000000000020000000000000011000000000000000100000000000000"
    "2000000000000000010000000000000000560000000000000156000000000000015600000000000000560000"
    "000000001000000000000000100e000078002d00e8030000000000000637e6d11a309760a6bc54c8800ba2c4"
    "52909fa51d237564ead6525e742631b388101a09fd2f028c2e08dd96e243a4f68847021e8f5d31fd2fc491c3"
    "e9515c01";
inline constexpr std::string_view sp23_signature =
    "0637e6d11a309760a6bc54c8800ba2c452909fa51d237564ead6525e742631b388101a09fd2f028c2e08dd96"
    "e243a4f68847021e8f5d31fd2fc491c3e9515c01";

// Vectors 30-39 belong to vpc-internet-gateways, so the specs being built
// side by side do not collide. Each is from an independent Python encoder
// (struct.pack and the cryptography package's Ed25519), not these codecs.
//
// Vector 24: a CardPlacement (.kiro/specs/bluefield2-control-card/, link
// type 26) for server 7, placement_version 2, split: control card
// "MT2133X00001", data card "MT2133X00002", signed with key 1 (key_id 1).
inline constexpr std::uint64_t placement24_server_id = 7;
inline constexpr std::uint16_t placement24_key_id = 1;
inline constexpr std::uint64_t placement24_version = 2;
inline constexpr std::string_view placement24 =
    "414b4350010001000700000000000000020000000000000002000000000000004d5432313333583030303031"
    "00000000000000000000000000000000000000004d5432313333583030303032000000000000000000000000"
    "00000000000000002492610e61891d8735993d59a9897debf7cbb2a0ce60dafe512e0a028e6f157116206941"
    "75e3c74ec9fa8c1e62f7d3acd5a87066622d3d48faaf8d8e1d0ac40c";
inline constexpr std::string_view placement24_signature =
    "2492610e61891d8735993d59a9897debf7cbb2a0ce60dafe512e0a028e6f15711620694175e3c74ec9fa8c1e"
    "62f7d3acd5a87066622d3d48faaf8d8e1d0ac40c";

// Vector 120: a CardPlacement as vector 24, placement_version 3,
// host_storage (.kiro/specs/storage-vm-nvme/ Requirement 19): control card
// "MT2133X00001", no data card, signed with key 1 (key_id 1). Numbers
// from 120 are storage-vm-nvme's.
inline constexpr std::uint64_t placement120_version = 3;
inline constexpr std::string_view placement120 =
    "414b4350010001000700000000000000030000000000000003000000000000004d5432313333583030303031"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000f5da13d34b918bbf6c7764d534541b58f9a36699902c7bf3e00297c5d7bf878903c9eec1"
    "2e56fb002fadd441f2e77a27283b271bf99161cf1b090460e3d99904";
inline constexpr std::string_view placement120_signature =
    "f5da13d34b918bbf6c7764d534541b58f9a36699902c7bf3e00297c5d7bf878903c9eec12e56fb002fadd441"
    "f2e77a27283b271bf99161cf1b090460e3d99904";

// Vector 25: an unsigned card_status report (format v2, kind 40) from
// server 7, report_seq 5: running slot B, fallback A, eMMC life 2 / 1,
// pre-EOL normal, up one day; carries 16 guest NICs and 32 volumes,
// measured at 2,000,000 packets/s and 400,000 IOPS; helm 300 MiB (no
// limit, no restarts), oar-net 3 GiB of 4 GiB (one restart), oar-blk
// 5 GiB of 6 GiB; SoC
// 71.5 C, NIC 80.2 C; eight cores at 120, 80, 990, 1000, 950, 970, 400
// and 410 per mille.
inline constexpr std::string_view report_card_status25 =
    "414b525002002800070000000000000005000000000000008000000000000000020108020302010180510100"
    "00000000100020000000000080841e00801a060001000000000000000000c012000000000000000000000000"
    "0200000001000000000000c00000000000000000010000000300000000000000000000400100000000000080"
    "010000000100cb020200220378005000de03e803b603ca0390019a01";

// Vector 26: an unsigned hardware_identity report (format v2) from server
// 7, report_seq 6: EK hash 0xE7 x 32, board "R640-7XK2", firmware "helm
// 1.5.0", 256 GiB, 40 CPUs, no host report yet, profile bluefield2, no
// slots or drives, one combined card: slot A running image 0xCA x 32, DPU
// mode, restricted, crypto extensions, Secure Boot and virtio-net
// emulation; model "MBF2H332A-AEEOT", PSID "MT_0000000765", serial
// "MT2133X00001", NIC firmware "24.35.2000", ATF and UEFI "4.2.0",
// emulation "virtio-net-controller 1.6".
inline constexpr std::string_view report_hardware_identity26 =
    "414b525002001900070000000000000006000000000000008001000000000000e7e7e7e7e7e7e7e7e7e7e7e7"
    "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7523634302d37584b32000000000000000000000000000000"
    "000000000000000068656c6d20312e352e300000000000000000000000000000000000000000000000000000"
    "4000000028000000000000000301000000000000010101010b000000cacacacacacacacacacacacacacacaca"
    "cacacacacacacacacacacacacacacaca4d42463248333332412d4145454f5400000000000000000000000000"
    "000000004d545f30303030303030373635000000000000000000000000000000000000004d54323133335830"
    "30303031000000000000000000000000000000000000000032342e33352e3230303000000000000000000000"
    "000000000000000000000000342e322e30000000000000000000000000000000000000000000000000000000"
    "342e322e3000000000000000000000000000000000000000000000000000000076697274696f2d6e65742d63"
    "6f6e74726f6c6c657220312e3600000000000000";

// Vector 27: a HelmGroup (.kiro/specs/helm-kvm-guests/, link type 27)
// for server 7, group_version 3: two guests, handover to a standby on
// helm guest image 0xD6 x 32, signed with key 1 (key_id 1).
inline constexpr std::uint64_t helm_group27_server_id = 7;
inline constexpr std::uint16_t helm_group27_key_id = 1;
inline constexpr std::uint64_t helm_group27_version = 3;
inline constexpr std::string_view helm_group27 =
    "414b484701000100070000000000000003000000000000000201000000000000d6d6d6d6d6d6d6d6d6d6d6d6"
    "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6a1dcbc5004fa083d51d97ac53c7079962588ab22bfe14ceb"
    "43e9e60869bc48c017ebf9d085dbff299dcad5b14fb40d0641596402ecf6506abcdf178f07da2b04";
inline constexpr std::string_view helm_group27_signature =
    "a1dcbc5004fa083d51d97ac53c7079962588ab22bfe14ceb43e9e60869bc48c017ebf9d085dbff299dcad5b1"
    "4fb40d0641596402ecf6506abcdf178f07da2b04";

// Vector 28: an unsigned helm_group_status report (format v2, kind 41)
// from server 7, report_seq 8, after vector 27's handover: group_version
// 3, epoch 0x2A, one failover, guest 2 active, change handover, measured
// image 0xA1 x 32; guest 1 fenced on 0xA1 x 32, guest 2 active on 0xD6 x
// 32 (one restart), guest 3 standby on 0xD6 x 32; oar-net restarted
// twice, oar-blk never.
inline constexpr std::string_view report_helm_group_status28 =
    "414b52500200290007000000000000000800000000000000c00000000000000003000000000000002a000000"
    "010000000204030200000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
    "0104000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a102030000"
    "01000000d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d60302000000000000"
    "d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6010000000200000002000000"
    "00000000";

// Vector 29: an unsigned hardware_identity report (format v2) from server
// 7, report_seq 9, of a `kvm` server: EK hash 0xE9 x 32, board
// "R640-9QK1", firmware "helm 1.6.0", 384 GiB, 96 CPUs, hull reported
// Secure Boot and IOMMU on, profile kvm, no slots, drives or cards, keys
// in the host TPM, not a confidential guest.
inline constexpr std::string_view report_hardware_identity29 =
    "414b525002001900070000000000000009000000000000007800000000000000e9e9e9e9e9e9e9e9e9e9e9e9"
    "e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9523634302d39514b31000000000000000000000000000000"
    "000000000000000068656c6d20312e362e300000000000000000000000000000000000000000000000000000"
    "6000000060000000070000000500010000000000";

// Vector 34: an unsigned hardware_identity report (format v2) from server
// 7, report_seq 9, of a `kvm` server with one storage VM
// (.kiro/specs/storage-vm-nvme/): vector 29's server on helm "helm 1.7.0",
// serving virtio_blk, nvme, nvme_tcp and iscsi.
inline constexpr std::string_view report_hardware_identity34 =
    "414b525002001900070000000000000009000000000000007800000000000000e9e9e9e9e9e9e9e9e9e9e9e9"
    "e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9523634302d39514b31000000000000000000000000000000"
    "000000000000000068656c6d20312e372e300000000000000000000000000000000000000000000000000000"
    "600000006000000007000000050001000f010000";

// Vector 35: an unsigned capacity report (format v2) from server 7,
// report_seq 9, of storage VM 1 (.kiro/specs/storage-vm-nvme/): slot 0,
// 25 Gb/s storage function, running with 3 vCPUs and a budget of 600k/200k
// IOPS and 5000/2500 MiB/s; drive 0 4 TiB (1 TiB allocated, 900k/250k
// IOPS, 6800/4000 MiB/s), drive 1 2 TiB in warning with the spare-capacity
// Critical Warning bit (500k/120k IOPS, 3200/1800 MiB/s).
inline constexpr std::string_view report_capacity35 =
    "414b525002001200070000000000000009000000000000008c0000000000000000010200a861000001030000"
    "c0270900400d030088130000c409000000010000000000000000000000040000000000000001000000000000"
    "00000000a0bb0d0090d00300901a0000a00f0000000000000000000001020100000000000000000000020000"
    "0000000000000000000000000000000020a10700c0d40100800c0000080700000000000000000000";

// Vector 30: a TunnelPeers (format v2) for server 7, VTEP fd00::1,
// peers_version 3, signed with key 1 (key_id 1): fd00::2 (WireGuard, key
// 0x22 x 32) and the edge VTEP fd00::e1 (WireGuard, key 0x33 x 32, edge).
inline constexpr std::string_view peers30 =
    "414b5450020001000700000000000000fd000000000000000000000000000001030000000000000002000000"
    "00000000fd000000000000000000000000000002010000000000000022222222222222222222222222222222"
    "22222222222222222222222222222222fd0000000000000000000000000000e1010100000000000033333333"
    "333333333333333333333333333333333333333333333333333333336c148c63f127bbe063c896cb1ab57c04"
    "a1524ef62f0c5a4086dfe3b8b999051b9366fd3a607e32d5ceb7d726e493420700048cbdd6c8636d22e5465a"
    "38df0404";
inline constexpr std::string_view peers30_signature =
    "6c148c63f127bbe063c896cb1ab57c04a1524ef62f0c5a4086dfe3b8b999051b9366fd3a607e32d5ceb7d726"
    "e493420700048cbdd6c8636d22e5465a38df0404";

// Vector 31: an EdgeMapping (format v1) snapshot part 0 of 2 for server 7,
// snapshot 0x5E01 at sequence 41, signed with key 1 (key_id 1):
//   pool 203.0.113.0/24, pool 2001:db8:ff00::/40,
//   igw of VNI 0xABCD = 0x6001,
//   203.0.113.9 -> 10.0.1.5, NIC 0x11 on fd00::2,
//   203.0.113.10 -> 10.0.1.10, NAT gateway 0x6003,
//   block 203.0.113.10:5120 of NAT gateway 0x6003 owned by fd00::2,
//   2001:db8:1200:1::5, NIC 0x11 on fd00::2.
inline constexpr std::uint64_t edge31_snapshot = 0x5E01;
inline constexpr std::string_view edge31 =
    "414b454d0100010007000000000000000100000002000000015e000000000000000000000000000029000000"
    "0000000007000000000000000101041800000000cb0071000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000001010628"
    "0000000020010db8ff0000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000001020000cdab0000000000000000000000000000"
    "0000000000000000000000000000000000000000016000000000000000000000000000000000000000000000"
    "000000000000000001040420cdab0000cb0071090000000000000000000000000a0001050000000000000000"
    "000000001100000000000000fd000000000000000000000000000002000000000000000001040420cdab0000"
    "cb00710a0000000000000000000000000a00010a000000000000000000000000036000000000000000000000"
    "000000000000000000000000000000000000000001050420cdab0000cb00710a000000000000000000000000"
    "000000000000000000000000000000000360000000000000fd00000000000000000000000000000200140000"
    "0000000001040680cdab000020010db812000001000000000000000520010db8120000010000000000000005"
    "1100000000000000fd000000000000000000000000000002000000000000000076978b803f239fa7aea79b19"
    "cd9cd3cfcd84b13f500ffa0667827328c25d2c773a82a93c52b77f95e2d1a95232ad64fe9f3811f61a3d6ff6"
    "5695e68ce204bf01";
inline constexpr std::string_view edge31_signature =
    "76978b803f239fa7aea79b19cd9cd3cfcd84b13f500ffa0667827328c25d2c773a82a93c52b77f95e2d1a952"
    "32ad64fe9f3811f61a3d6ff65695e68ce204bf01";

// Vector 32: an EdgeMapping (format v1) delta for server 7 covering
// sequences 42 to 43, signed with key 1 (key_id 1): remove 203.0.113.9,
// then put the eigw of VNI 0xABCD = 0x6002.
inline constexpr std::string_view edge32 =
    "414b454d010001000700000000000000020000000100000000000000000000002a000000000000002b000000"
    "0000000002000000000000000204042000000000cb0071090000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000001030000"
    "cdab000000000000000000000000000000000000000000000000000000000000000000000260000000000000"
    "000000000000000000000000000000000000000000000000cb359ff64fa078c11c1c8c0039a25b6e54a255e1"
    "90c49a6e8ea01844e88650d0c2dd210c1c3128f4b2fa7671e9a3a0bc2d5f1418d3bd471d72a20e5ce4e49903";
inline constexpr std::string_view edge32_signature =
    "cb359ff64fa078c11c1c8c0039a25b6e54a255e190c49a6e8ea01844e88650d0c2dd210c1c3128f4b2fa7671"
    "e9a3a0bc2d5f1418d3bd471d72a20e5ce4e49903";

// Vector 33: an InstanceMetadata (format v2) for server 7, NIC 0x11,
// metadata_version 3, VNI 0xABCD, signed with key 1 (key_id 1): endpoint
// enabled, tokens required, hop limit 2, device 0, launch 0, pending
// 1700000000; i-0123456789abcdef0, ami-0123456789abcdef0, m5.large,
// 123456789012, ip-10-0-1-5.ec2.internal, harbor-1a, harbor-1,
// eni-0123456789abcdef0, vpc-0123456789abcdef0; associations
// 10.0.1.5 -> 203.0.113.9 and 10.0.1.6 -> 203.0.113.20; user data
// "#!/bin/sh\necho hi\n".
inline constexpr std::string_view metadata33 =
    "414b494d02000100070000000000000011000000000000000300000000000000cdab00000101020000000000"
    "1200000000f153650000000013692d303132333435363738396162636465663015616d692d30313233343536"
    "37383961626364656630086d352e6c617267650c3132333435363738393031321869702d31302d302d312d35"
    "2e6563322e696e7465726e616c09686172626f722d316108686172626f722d3115656e692d30313233343536"
    "37383961626364656630157670632d3031323334353637383961626364656630020a000105cb0071090a0001"
    "06cb00711423212f62696e2f73680a6563686f2068690ae9c90fea5144b4d47259ed6fc3c018fddbc03e816f"
    "75cde9990abe19886c3abc054c16fd76bd913f752f5ec88e5d5f18f188d94f24ca61617bfb1f4a1bfe1c02";
inline constexpr std::string_view metadata33_signature =
    "e9c90fea5144b4d47259ed6fc3c018fddbc03e816f75cde9990abe19886c3abc054c16fd76bd913f752f5ec8"
    "8e5d5f18f188d94f24ca61617bfb1f4a1bfe1c02";

// Vectors 90-99 belong to fleet-scale-networking, so the specs being built
// side by side stop colliding on the next free number.
//
// Vector 90: a VtepCredential (format v1, .kiro/specs/fleet-scale-networking/)
// signed with key 1 (key_id 1): server 7, cell 3, modes WireGuard, slot 1,
// key_epoch 2, VTEP fd00::1, public key RFC 7748 section 6.1 Alice's
// (8520f009...), not_before 1800000000, not_after 1800086400, serial 0x10.
inline constexpr std::uint64_t credential90_server_id = 7;
inline constexpr std::uint16_t credential90_key_id = 1;
inline constexpr std::uint64_t credential90_not_before = 1'800'000'000;
inline constexpr std::string_view credential90_public_key =
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
inline constexpr std::string_view credential90 =
    "414b56430100010007000000000000000300000001010200fd0000000000000000000000000000018520f009"
    "8930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a00d2496b0000000080234b6b00000000"
    "1000000000000000ba98a97e5de850b1e7360bfb376ded30e80753f2ee12ca7f6b1938232677de660c69500b"
    "b275fdc138714a1792be1120dd571da1cb1acd1364f1a8c466b63705";
inline constexpr std::string_view credential90_signature =
    "ba98a97e5de850b1e7360bfb376ded30e80753f2ee12ca7f6b1938232677de660c69500bb275fdc138714a17"
    "92be1120dd571da1cb1acd1364f1a8c466b63705";

// Vector 91: a CredentialRevocations list (format v1) for cell 3, signed
// with key 2 (key_id 2), list_version 4, two entries: serial 0x0C until
// 1800086400 and serial 0x0F until 1800043200.
inline constexpr std::uint16_t revocations91_key_id = 2;
inline constexpr std::uint32_t revocations91_cell_id = 3;
inline constexpr std::uint64_t revocations91_list_version = 4;
inline constexpr std::string_view revocations91 =
    "414b4352010002000300000000000000040000000000000002000000000000000c0000000000000080234b6b"
    "000000000f00000000000000c07a4a6b0000000078f2faf25db9394c6fe5f44f5130977619f34e5c592c1919"
    "a05010ba82f9d6b75688646d37ee33f63f7d76f41734aee5501a8ac920ffeb9ce4249df93137600c";
inline constexpr std::string_view revocations91_signature =
    "78f2faf25db9394c6fe5f44f5130977619f34e5c592c1919a05010ba82f9d6b75688646d37ee33f63f7d76f4"
    "1734aee5501a8ac920ffeb9ce4249df93137600c";

// Vectors 110-119 are kythira's fleet-cells.
//
// Vector 110: a CellKeyCertificate (format v1) from root key 1 (key_id 1)
// certifying key 2's public key as cell 3's key 0x10 for purpose cell,
// valid from 1,795,000,000 for 30 days, serial 5.
inline constexpr std::uint16_t cell_cert110_key_id = 1;
inline constexpr std::uint32_t cell_cert110_cell_id = 3;
inline constexpr std::uint16_t cell_cert110_cell_key_id = 0x10;
inline constexpr std::uint64_t cell_cert110_not_before = 1'795'000'000;
inline constexpr std::uint64_t cell_cert110_serial = 5;
inline constexpr std::string_view cell_cert110 =
    "414b434b010001000300000010000100000000003d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968c"
    "c0cd55f12af4660cc086fd6a00000000c013256b000000000500000000000000c6944f47866fdc1b4779b77c"
    "662e2fa6fb5d51f522bf389dcf541780cbe41d2990c367162b240c5eab06152979b59982c80f6252547b9213"
    "049ce40cff598f01";
inline constexpr std::string_view cell_cert110_signature =
    "c6944f47866fdc1b4779b77c662e2fa6fb5d51f522bf389dcf541780cbe41d2990c367162b240c5eab061529"
    "79b59982c80f6252547b9213049ce40cff598f01";

// Vector 111: a CellKeyRevocations list (format v1) from root key 1
// (key_id 1), list_version 2, revoking serial 3 (until vector 110's
// not_before plus one day) and serial 4 (plus two days).
inline constexpr std::uint16_t cell_rev111_key_id = 1;
inline constexpr std::uint64_t cell_rev111_list_version = 2;
inline constexpr std::string_view cell_rev111 =
    "414b4b5201000100000000000000000002000000000000000200000000000000030000000000000040d8fe6a"
    "000000000400000000000000c029006b000000000ff03b4472270876c5cf2c491a0c09345aba84bbb5e3d965"
    "8139c62ba658c25a68c3ad215d68d5f16f71dd3565e95a59a0f593a7bddd826e334534bce6fb370c";
inline constexpr std::string_view cell_rev111_signature =
    "0ff03b4472270876c5cf2c491a0c09345aba84bbb5e3d9658139c62ba658c25a68c3ad215d68d5f16f71dd35"
    "65e95a59a0f593a7bddd826e334534bce6fb370c";

// Vector 112: a HostRelease (format v1, fleet-cells task 9) from image key
// 2 (key_id 2): release 7 of a hull image of 0x2A5123 bytes on rollout
// channel 1, any firmware, image digest bytes 0x01..0x20 and manifest name
// bytes 0x21..0x40.
inline constexpr std::uint16_t release112_key_id = 2;
inline constexpr std::uint64_t release112_image_version = 7;
inline constexpr std::uint64_t release112_size = 0x2A'5123;
inline constexpr std::string_view release112 =
    "414b485201000200070000000000000023512a000000000001010000000000000102030405060708090a0b0c"
    "0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738"
    "393a3b3c3d3e3f409faa06e589e479d2593dc791b1139e51c175c8e097a458bbe4500fe2d38241bdb502b231"
    "0a7e20a2b9808b500db4b467a56e014ca040a8736cce9310c2469506";
inline constexpr std::string_view release112_signature =
    "9faa06e589e479d2593dc791b1139e51c175c8e097a458bbe4500fe2d38241bdb502b2310a7e20a2b9808b50"
    "0db4b467a56e014ca040a8736cce9310c2469506";

// Vectors 100-109 are kythira's ec2-controller-scale (batch signatures).
//
// Vector 100: a batch of three frames (the ASCII strings
// "ak batch vector 100 frame 0", "... frame 1" and "... frame 2"), so the
// last leaf is paired with itself, signed with key 1 (key_id 1) over
// batch_signed_message. batch100_trailer2 is frame 2's encoded trailer.
inline constexpr std::uint16_t batch100_key_id = 1;
inline constexpr std::string_view batch100_frame0 =
    "616b20626174636820766563746f7220313030206672616d652030";
inline constexpr std::string_view batch100_frame1 =
    "616b20626174636820766563746f7220313030206672616d652031";
inline constexpr std::string_view batch100_frame2 =
    "616b20626174636820766563746f7220313030206672616d652032";
inline constexpr std::string_view batch100_root =
    "05ccf7d52a98499f81063b15917f77052e7b693e837b56cc0bd2c775dedcc335";
inline constexpr std::string_view batch100_signature =
    "2e096e1bc87d913869ceed5db52154ff6097dd3022d2b6f64c4ab8f5c04342b70863e9f713c29ee9844ae7e7"
    "a342c24cb862d4b56a119832fb4b582d9a0e1805";
inline constexpr std::string_view batch100_trailer2 =
    "05ccf7d52a98499f81063b15917f77052e7b693e837b56cc0bd2c775dedcc335020002003d0785468e9710f5"
    "37bf4595b0dfe2c679c586e7a24c2876fa2905b98dfc60aa3b210bf616dc193ecc8a50158f4753ca9388319f"
    "6ae4c6b711e8028f6f2f20b32e096e1bc87d913869ceed5db52154ff6097dd3022d2b6f64c4ab8f5c04342b7"
    "0863e9f713c29ee9844ae7e7a342c24cb862d4b56a119832fb4b582d9a0e1805";

// Vector 101: a batch of one frame ("ak batch vector 101 single frame"):
// the root is the leaf and the proof is empty. Signed with key 2 (key_id 2).
inline constexpr std::uint16_t batch101_key_id = 2;
inline constexpr std::string_view batch101_frame =
    "616b20626174636820766563746f72203130312073696e676c65206672616d65";
inline constexpr std::string_view batch101_root =
    "2ddee668e925a40fe5e2d167fcf136b8022bbfe2c9d353cb3a125b5adef49ac9";
inline constexpr std::string_view batch101_trailer =
    "2ddee668e925a40fe5e2d167fcf136b8022bbfe2c9d353cb3a125b5adef49ac9000000003597f26bfa068587"
    "3c0b742c719a806bf4cd096fab6c5fa7daf39b83e0a87180885b574724ae4b394ff88f5f5e518262380bb642"
    "2871a60d0c411ad2718bbe06";

// Vector 92: a VpcStream delta (format v1, .kiro/specs/fleet-scale-networking/
// design "VPC streams") signed with key 1 (key_id 1): VPC 0x0FC00001, VNI
// 0xABCD, incarnation 1, every cell, sequences 7 to 8, four records:
//   put    NIC binding 0x11, subnet 0x5B01, VTEP fd00::1, MAC 02:00:00:00:00:11
//   put    IPv4 address 10.0.1.5 for NIC 0x11
//   remove IPv4 address 10.0.1.4
//   put    route in table 1: 10.0.2.0/24 to NIC 0x11
inline constexpr std::uint16_t stream92_key_id = 1;
inline constexpr std::uint64_t stream92_vpc_id = 0x0FC0'0001;
inline constexpr std::uint32_t stream92_vni = 0xABCD;
inline constexpr std::string_view stream92 =
    "414b5653010001000100c00f00000000cdab0000010000000000000002000000010000000000000000000000"
    "00000000070000000000000008000000000000000400000068000000010128001100000000000000015b0000"
    "00000000fd000000000000000000000000000001020000000011000002010c000a0001051100000000000000"
    "020204000a00010407012000010004180a000200000000000000000000000000020000001100000000000000"
    "8df839d248ef1d4374c1e41f43f9ae14647bd9d32e22d58a8356c3434fb1697a2deb0ad3ae68a26e7818b8ed"
    "c9094d472801daa01dfd4e4a8881de9313fb2806";
inline constexpr std::string_view stream92_signature =
    "8df839d248ef1d4374c1e41f43f9ae14647bd9d32e22d58a8356c3434fb1697a2deb0ad3ae68a26e7818b8ed"
    "c9094d472801daa01dfd4e4a8881de9313fb2806";

// Vector 93: a LookupEntry (format v1, .kiro/specs/fleet-scale-networking/
// design "Lookups for very large VPCs") signed with key 1 (key_id 1): VNI
// 0xABCD, incarnation 1, current at sequence 9, not after 2027-01-01,
// answering the IPv4 query 10.0.1.5 with four records:
//   NIC binding 0x11, subnet 0x5B01, VTEP fd00::1, MAC 02:00:00:00:00:11
//   IPv4 address 10.0.1.5, IPv6 address fd00::5, membership in group 0x51
inline constexpr std::uint16_t lookup93_key_id = 1;
inline constexpr std::uint32_t lookup93_vni = 0xABCD;
inline constexpr std::string_view lookup93 =
    "414b4d4501000100cdab000001000000090000000000000000d48bcea201000001000000000000000a000105"
    "0000000000000000000000000400000074000000010128001100000000000000015b000000000000fd000000"
    "000000000000000000000001020000000011000002010c000a000105110000000000000003011800fd000000"
    "00000000000000000000000511000000000000000c0118001100000000000000010000000000000051000000"
    "0000000095ba98a8b56b489bde31991bc7cab99fd92e78f94a29634d999cade6370e0ef07ddcba105ad60f84"
    "8a9312a3b820ae592f10ca16d5de16cd8d22153d2f8df602";
inline constexpr std::string_view lookup93_signature =
    "95ba98a8b56b489bde31991bc7cab99fd92e78f94a29634d999cade6370e0ef07ddcba105ad60f848a9312a3"
    "b820ae592f10ca16d5de16cd8d22153d2f8df602";

// Vector 94: an EdgeGroup (format v1, .kiro/specs/fleet-scale-networking/
// design "Edge groups") signed with key 1 (key_id 1): group 0x51 at
// version 2 in cell 3, edge roles fd00::1 and fd00::2, public prefixes
// 198.51.100.0/24 and 2001:db8:7::/48.
inline constexpr std::uint16_t edgegroup94_key_id = 1;
inline constexpr std::uint32_t edgegroup94_group_id = 0x51;
inline constexpr std::string_view edgegroup94 =
    "414b454701000100030000005100000002000000000000000200020000000000fd0000000000000000000000"
    "000000010000000000000000fd00000000000000000000000000000200000000000000000418000000000000"
    "c6336400000000000000000000000000063000000000000020010db8000700000000000000000000c53af98a"
    "5751b07a44b406ad2d20184328497b09c6cb2c6a41522e339c037de1f4380347451c921cafa1eb0647fc25ba"
    "927daf3ba6745f9f6e6378208b1c1b02";
inline constexpr std::string_view edgegroup94_signature =
    "c53af98a5751b07a44b406ad2d20184328497b09c6cb2c6a41522e339c037de1f4380347451c921cafa1eb06"
    "47fc25ba927daf3ba6745f9f6e6378208b1c1b02";
// Vector 113: a ServiceVmLayout (format v1, hull-host-agent task 13a)
// signed with key 1 (key_id 1): server 7, generation 3, one khold
// service VM.
inline constexpr std::uint16_t layout113_key_id = 1;
inline constexpr std::uint64_t layout113_server_id = 7;
inline constexpr std::uint64_t layout113_generation = 3;
inline constexpr std::string_view layout113_text =
    "service-vm khold cpus 8-10 mem 8192M drives S1 net vf 0000:41:00.0/3\n";
inline constexpr std::string_view layout113 =
    "414b534c01000100070000000000000003000000000000004500000000000000736572766963652d766d206b"
    "686f6c64206370757320382d3130206d656d20383139324d20647269766573205331206e6574207666203030"
    "30303a34313a30302e302f330ac8b326c21bf82c819b27aca6edbd05e8c75812e0f369a0559b0c4e08d7423b"
    "a13290fc02ff1fa39ca6c1b35232a4f91017edd6585bb7ad3f688ffe549309e007";
inline constexpr std::string_view layout113_signature =
    "c8b326c21bf82c819b27aca6edbd05e8c75812e0f369a0559b0c4e08d7423ba13290fc02ff1fa39ca6c1b352"
    "32a4f91017edd6585bb7ad3f688ffe549309e007";
}  // namespace ak::proto::vectors
