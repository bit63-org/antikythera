// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/server-provisioning/ Requirement 6: the hardware identity
// helm reports. What goes into the report (helm's own identity, each
// slot's board and a storage slot's drives, hull's host facts once
// reported), reporting only on change, the baseline kept in the sealed
// store and compared after a restart, a baseline taken only once every
// slot has answered, and a rolled-back store losing the baseline.

#define BOOST_TEST_MODULE hardware_identity_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/sha.h>

#include "helm/flash.hpp"
#include "helm/hardware_identity.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"
#include "proto/report.hpp"

namespace {

namespace helm = ak::helm;
namespace oar = ak::helm::oar;
namespace proto = ak::proto;

constexpr std::uint64_t flash_size = std::uint64_t{1} << 20;
constexpr std::uint64_t server = 7;
constexpr std::uint64_t drive_bytes = std::uint64_t{4} << 40;

auto ephemeral_anchor() -> std::unique_ptr<helm::SoftwareStoreAnchor> {
    auto a = helm::SoftwareStoreAnchor::ephemeral();
    BOOST_REQUIRE(a.has_value());
    return std::move(*a);
}

auto open_store(helm::Flash& f, helm::StoreAnchor& a) -> helm::SealedStore {
    auto s = helm::SealedStore::open(f, a);
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto helm_identity() -> helm::HelmIdentity {
    helm::HelmIdentity h;
    h.ek_hash.fill(std::byte{0x11});
    h.board_serial = proto::identity_text("HELM-1");
    h.firmware = proto::identity_text("helm 1.0");
    return h;
}

auto board(std::string_view serial, std::vector<oar::RoleDrive> drives = {}) -> oar::RoleIdentity {
    return {.serial = proto::identity_text(serial),
            .firmware = proto::identity_text("fw 2"),
            .drives = std::move(drives)};
}

// A BlueField card entry as helm's card gate builds it.
auto card(std::string_view serial, proto::CardUse use) -> proto::IdentityCard {
    return {.use = use,
            .slot = std::nullopt,
            .mode = proto::CardMode::dpu,
            .restriction = proto::HostRestriction::restricted,
            .flags = proto::card_crypto,
            .image_digest = {},
            .model = proto::identity_text("MBF2M345A-HECOT"),
            .psid = proto::identity_text("MT_0000000765"),
            .serial = proto::identity_text(serial),
            .nic_firmware = proto::identity_text("24.35.1012"),
            .atf = proto::identity_text("v2.2(release):4.2.0"),
            .uefi = proto::identity_text("4.2.0-77-g4e2d9a1"),
            .emulation = {}};
}

auto drive(std::string_view serial) -> oar::RoleDrive {
    return {.serial = proto::identity_text(serial), .size_bytes = drive_bytes};
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_report_carries_helm_slots_and_storage_drives) {
    helm::HardwareIdentityTracker t{server, helm_identity(), nullptr};
    t.set_slot(2, oar::Role::hold, board("STOR-2", {drive("D-A"), drive("D-B")}));
    t.set_slot(0, oar::Role::net, board("NET-0", {drive("ignored")}));

    const auto id = t.current();
    BOOST_TEST((id.ek_hash == helm_identity().ek_hash));
    BOOST_TEST(proto::identity_text_view(id.board_serial) == "HELM-1");
    BOOST_TEST((id.profile == proto::Profile::harbor));
    BOOST_TEST(id.flags == 0);  // hull has not reported the host
    BOOST_REQUIRE(id.slots.size() == 2U);
    BOOST_TEST(id.slots[0].slot == 0);
    BOOST_TEST((id.slots[0].kind == proto::SlotKind::network));
    BOOST_TEST(id.slots[1].slot == 2);
    BOOST_TEST((id.slots[1].kind == proto::SlotKind::storage));
    // Only a storage slot lists drives.
    BOOST_REQUIRE(id.drives.size() == 2U);
    BOOST_TEST(id.drives[0].slot == 2);
    BOOST_TEST(proto::identity_text_view(id.drives[0].serial) == "D-A");
    BOOST_TEST(id.drives[1].size_bytes == drive_bytes);
    // It encodes: the report is well formed.
    BOOST_TEST(
        proto::encode_report({.server_id = server, .report_seq = 1, .body = id}).has_value());

    t.set_host({.secure_boot = true, .iommu = true, .memory_bytes = 1U << 30, .cpu_count = 8});
    const auto with_host = t.current();
    BOOST_TEST(with_host.flags == (proto::identity_host_reported | proto::identity_secure_boot |
                                   proto::identity_iommu));
    BOOST_TEST(with_host.cpu_count == 8U);
}

// helm-kvm-guests task 7: a helm guest reports where its keys are, which
// the controller records as the host's trust level.
BOOST_AUTO_TEST_CASE(a_helm_guest_reports_its_key_custody) {
    auto h = helm_identity();
    h.profile = proto::Profile::kvm;
    helm::HardwareIdentityTracker software{server, h, nullptr};
    const auto id = software.current();
    BOOST_TEST((id.key_custody == std::optional{proto::KeyCustody::software}));
    BOOST_TEST(id.guest_flags == 0U);
    BOOST_TEST(
        proto::encode_report({.server_id = server, .report_seq = 1, .body = id}).has_value());

    h.key_custody = proto::KeyCustody::tpm;
    h.guest_flags = proto::guest_confidential;
    helm::HardwareIdentityTracker tpm{server, h, nullptr};
    const auto with_tpm = tpm.current();
    BOOST_TEST((with_tpm.key_custody == std::optional{proto::KeyCustody::tpm}));
    BOOST_TEST(with_tpm.guest_flags == proto::guest_confidential);
    BOOST_TEST(
        proto::encode_report({.server_id = server, .report_seq = 1, .body = with_tpm}).has_value());

    // Only kvm reports either: the report refuses them elsewhere.
    h.profile = proto::Profile::harbor;
    helm::HardwareIdentityTracker harbor{server, h, nullptr};
    const auto plain = harbor.current();
    BOOST_TEST(!plain.key_custody.has_value());
    BOOST_TEST(plain.guest_flags == 0U);
    BOOST_TEST(
        proto::encode_report({.server_id = server, .report_seq = 1, .body = plain}).has_value());
}

BOOST_AUTO_TEST_CASE(a_storage_host_reports_its_service_vms_but_not_as_hardware) {
    auto h = helm_identity();
    h.profile = proto::Profile::kvm;
    helm::HardwareIdentityTracker t{server, h, nullptr};
    BOOST_TEST(t.poll(true).has_value());  // the baseline, with none
    t.set_service_vm(1, proto::split_refused | 2);
    t.set_service_vm(2, proto::split_refused | 2);
    t.set_service_vm(1, proto::split_refused | 2);  // again: still two
    const auto update = t.poll(true);
    BOOST_REQUIRE(update.has_value());
    BOOST_TEST(update->report.service_vms == 2U);
    BOOST_TEST(update->report.split == (proto::split_refused | 2U));
    BOOST_TEST(!update->changed);  // the layout's, not a hardware change
    BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = update->report})
                   .has_value());
    BOOST_TEST(!t.poll(true).has_value());

    // Not on a card: the report refuses service VMs there.
    h.profile = proto::Profile::harbor;
    helm::HardwareIdentityTracker card{server, h, nullptr};
    card.set_service_vm(1, proto::split_not_mixed);
    BOOST_TEST(card.current().service_vms == 0U);
}

// storage-vm-nvme Requirement 20.4: a host with direct drives says so in
// block_interfaces, which is the image's, not the hardware's.
BOOST_AUTO_TEST_CASE(a_host_with_direct_drives_offers_them) {
    auto h = helm_identity();
    h.profile = proto::Profile::kvm;
    helm::HardwareIdentityTracker t{server, h, nullptr};
    BOOST_TEST(t.current().block_interfaces == 0U);
    BOOST_TEST(t.poll(true).has_value());  // the baseline, with none
    t.set_direct_drive(9, 0);
    t.set_direct_drive(9, 1);
    t.set_direct_drive(9, 0);
    const auto update = t.poll(true);
    BOOST_REQUIRE(update.has_value());
    BOOST_TEST(update->report.block_interfaces ==
               (proto::block_interface_bit(proto::GuestBlockInterface::virtio_blk) |
                proto::block_interface_bit(proto::GuestBlockInterface::direct_drive)));
    BOOST_TEST(!update->changed);
    BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = update->report})
                   .has_value());
    BOOST_TEST(!t.poll(true).has_value());
}

BOOST_AUTO_TEST_CASE(a_report_is_sent_first_and_then_only_on_change) {
    helm::HardwareIdentityTracker t{server, helm_identity(), nullptr};
    t.set_slot(1, oar::Role::blk, board("BLK-1"));
    const auto first = t.poll();
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST(!first->changed);  // the first report is the baseline
    BOOST_TEST(t.baseline().has_value());
    BOOST_TEST(!t.poll().has_value());

    // The same answer again (a sideband that dropped and came back).
    t.set_slot(1, oar::Role::blk, board("BLK-1"));
    BOOST_TEST(!t.poll().has_value());

    t.set_slot(1, oar::Role::blk, board("BLK-9"));
    const auto swapped = t.poll();
    BOOST_REQUIRE(swapped.has_value());
    BOOST_TEST(swapped->changed);
    BOOST_TEST(proto::identity_text_view(swapped->report.slots[0].serial) == "BLK-9");

    // Put back: reported again, and no longer a change.
    t.set_slot(1, oar::Role::blk, board("BLK-1"));
    const auto back = t.poll();
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(!back->changed);
}

BOOST_AUTO_TEST_CASE(no_baseline_is_taken_until_every_slot_has_answered) {
    helm::HardwareIdentityTracker t{server, helm_identity(), nullptr};
    t.set_slot(0, oar::Role::net, board("NET-0"));
    const auto early = t.poll(false);
    BOOST_REQUIRE(early.has_value());  // reported all the same
    BOOST_TEST(!early->changed);
    BOOST_TEST(!t.baseline().has_value());

    t.set_slot(1, oar::Role::khold, board("STOR-1", {drive("D-1")}));
    const auto settled = t.poll(true);
    BOOST_REQUIRE(settled.has_value());
    BOOST_TEST(!settled->changed);  // the late slot is not new hardware
    BOOST_REQUIRE(t.baseline().has_value());
    BOOST_TEST(t.baseline()->slots.size() == 2U);
}

BOOST_AUTO_TEST_CASE(host_facts_complete_the_baseline_rather_than_change_it) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    const helm::HostIdentity host{
        .secure_boot = true, .iommu = true, .memory_bytes = 1U << 30, .cpu_count = 8};
    {
        auto store = open_store(flash, *anchor);
        helm::HardwareIdentityTracker t{server, helm_identity(), &store};
        t.load();
        t.set_slot(0, oar::Role::net, board("NET-0"));
        BOOST_REQUIRE(t.poll().has_value());
        t.set_host(host);
        const auto u = t.poll();
        BOOST_REQUIRE(u.has_value());
        BOOST_TEST(!u->changed);
        BOOST_TEST((t.baseline()->flags & proto::identity_host_reported) != 0);
    }
    // After helm restarts, hull has not reported yet: still no change.
    auto store = open_store(flash, *anchor);
    helm::HardwareIdentityTracker t{server, helm_identity(), &store};
    t.load();
    BOOST_REQUIRE(t.baseline().has_value());
    BOOST_TEST(t.baseline()->cpu_count == 8U);
    t.set_slot(0, oar::Role::net, board("NET-0"));
    const auto before_hull = t.poll();
    BOOST_REQUIRE(before_hull.has_value());
    BOOST_TEST(!before_hull->changed);
    // hull reports less memory than was enrolled: a change.
    t.set_host({.secure_boot = true, .iommu = true, .memory_bytes = 1U << 29, .cpu_count = 8});
    const auto less = t.poll();
    BOOST_REQUIRE(less.has_value());
    BOOST_TEST(less->changed);
}

BOOST_AUTO_TEST_CASE(the_baseline_survives_a_restart_and_catches_a_swap) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    {
        auto store = open_store(flash, *anchor);
        helm::HardwareIdentityTracker t{server, helm_identity(), &store};
        t.load();
        t.set_slot(3, oar::Role::hold, board("STOR-3", {drive("D-1")}));
        BOOST_REQUIRE(t.poll().has_value());
    }
    auto store = open_store(flash, *anchor);
    helm::HardwareIdentityTracker t{server, helm_identity(), &store};
    t.load();
    BOOST_REQUIRE(t.baseline().has_value());
    t.set_slot(3, oar::Role::hold, board("STOR-3", {drive("D-2")}));  // a drive swapped
    const auto u = t.poll();
    BOOST_REQUIRE(u.has_value());
    BOOST_TEST(u->changed);

    // Another server's baseline is not this one's.
    helm::HardwareIdentityTracker other{server + 1, helm_identity(), &store};
    other.load();
    BOOST_TEST(!other.baseline().has_value());
}

// dpu-profiles Requirement 1.5: a server changes profile only through
// decommission and re-enrollment, so the same boards under another profile
// differ from the baseline.
BOOST_AUTO_TEST_CASE(another_profile_is_a_hardware_change) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    {
        auto store = open_store(flash, *anchor);
        helm::HardwareIdentityTracker t{server, helm_identity(), &store};
        t.load();
        t.set_slot(1, oar::Role::net, board("NET-1"));
        const auto first = t.poll();
        BOOST_REQUIRE(first.has_value());
        BOOST_TEST((first->report.profile == proto::Profile::harbor));
    }
    auto store = open_store(flash, *anchor);
    auto moved = helm_identity();
    moved.profile = proto::Profile::bluefield2;
    helm::HardwareIdentityTracker t{server, moved, &store};
    t.load();
    BOOST_REQUIRE(t.baseline().has_value());
    t.set_slot(1, oar::Role::net, board("NET-1"));
    const auto u = t.poll();
    BOOST_REQUIRE(u.has_value());
    BOOST_TEST((u->report.profile == proto::Profile::bluefield2));
    BOOST_TEST(u->changed);
}

BOOST_AUTO_TEST_CASE(clearing_the_baseline_takes_the_next_report_as_it) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    auto store = open_store(flash, *anchor);
    helm::HardwareIdentityTracker t{server, helm_identity(), &store};
    t.load();
    t.set_slot(0, oar::Role::net, board("NET-0"));
    BOOST_REQUIRE(t.poll().has_value());
    t.clear_baseline();
    BOOST_TEST(!store.contains(helm::identity_baseline_object));
    t.set_slot(0, oar::Role::net, board("NET-7"));
    const auto u = t.poll();
    BOOST_REQUIRE(u.has_value());
    BOOST_TEST(!u->changed);
    BOOST_TEST(store.contains(helm::identity_baseline_object));
}

BOOST_AUTO_TEST_CASE(a_rolled_back_store_loses_the_baseline) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    std::vector<std::byte> old_copy;
    {
        auto store = open_store(flash, *anchor);
        helm::HardwareIdentityTracker t{server, helm_identity(), &store};
        t.load();
        t.set_slot(0, oar::Role::net, board("NET-0"));
        BOOST_REQUIRE(t.poll().has_value());
        old_copy = flash.bytes();
        BOOST_REQUIRE(store.put("other", std::vector<std::byte>{std::byte{1}}).has_value());
    }
    flash.bytes() = old_copy;
    auto store = open_store(flash, *anchor);
    BOOST_REQUIRE(store.rolled_back());
    helm::HardwareIdentityTracker t{server, helm_identity(), &store};
    t.load();
    BOOST_TEST(!t.baseline().has_value());
    BOOST_TEST(!store.contains(helm::identity_baseline_object));
}

BOOST_AUTO_TEST_CASE(the_key_hash_is_sha256) {
    const std::array<std::byte, 3> key{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    const auto h = helm::key_hash(key);
    BOOST_REQUIRE(h.has_value());
    std::array<unsigned char, SHA256_DIGEST_LENGTH> want{};
    SHA256(reinterpret_cast<const unsigned char*>(key.data()), key.size(), want.data());
    BOOST_TEST(std::memcmp(h->data(), want.data(), want.size()) == 0);
}

// bluefield2-control-card Requirements 1.3 and 1.4: the cards go into the
// report in serial order, only on a BlueField board, and an image update
// (slot, digest, debug flag) or a restriction change is reported but is
// not a hardware change; another card is.
BOOST_AUTO_TEST_CASE(cards_are_reported_and_only_a_card_swap_is_a_change) {
    helm::HardwareIdentityTracker harbor{server, helm_identity(), nullptr};
    harbor.set_cards({card("MT2133X00001", proto::CardUse::combined)});
    BOOST_TEST(harbor.current().cards.empty());

    auto bf2 = helm_identity();
    bf2.profile = proto::Profile::bluefield2;
    helm::HardwareIdentityTracker t{server, bf2, nullptr};
    t.set_cards({card("MT2133X00002", proto::CardUse::data),
                 card("MT2133X00001", proto::CardUse::control)});
    t.set_slot(1, oar::Role::net, board("NET-1"));
    const auto first = t.poll();
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST(!first->changed);
    BOOST_REQUIRE(first->report.cards.size() == 2U);
    BOOST_TEST(proto::identity_text_view(first->report.cards[0].serial) == "MT2133X00001");
    BOOST_TEST((first->report.cards[1].use == proto::CardUse::data));
    BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = first->report})
                   .has_value());

    // A new card image in slot b: reported, not a change.
    auto updated = card("MT2133X00001", proto::CardUse::control);
    updated.slot = proto::CardSlot::b;
    updated.image_digest.fill(std::byte{0x5A});
    updated.flags |= proto::card_debug_image;
    updated.restriction = proto::HostRestriction::unrestricted;
    t.set_cards({updated, card("MT2133X00002", proto::CardUse::data)});
    const auto image = t.poll();
    BOOST_REQUIRE(image.has_value());
    BOOST_TEST(!image->changed);
    BOOST_TEST((image->report.cards[0].slot == proto::CardSlot::b));

    // The data card swapped for another.
    t.set_cards({updated, card("MT2133X00009", proto::CardUse::data)});
    const auto swapped = t.poll();
    BOOST_REQUIRE(swapped.has_value());
    BOOST_TEST(swapped->changed);

    // More than four is cut to the four the report carries.
    t.set_cards({card("A1", proto::CardUse::control), card("A2", proto::CardUse::data),
                 card("A3", proto::CardUse::data), card("A4", proto::CardUse::data),
                 card("A5", proto::CardUse::data)});
    BOOST_TEST(t.current().cards.size() == proto::max_identity_cards);
}
