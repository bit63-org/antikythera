// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 7: the factory installer's
// pieces that run off the card. The eMMC layout plan, the GPT it writes
// (checked against sgdisk's view of the same bytes by card/install-
// smoke.sh), strict decoding, the slot boot entries and the rule for
// keeping the sealed store on a reinstall. Also the Secure Boot and
// debug image facts helm reports for the card (Requirements 4.2, 5.3).
// The helm_disk suite checks the same pieces for a kvm host's helm disk
// (ak-host-install, helm-kvm-guests task 10b).

#define BOOST_TEST_MODULE card_installer_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "card/gpt.hpp"
#include "card/installer.hpp"
#include "common/wire.hpp"
#include "helm/card_checks.hpp"
#include "helm/card_slots.hpp"
#include "helm/efi_vars.hpp"
#include "helm/helm_disk.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace card = ak::card;
namespace helm = ak::helm;
using ak::test::unit_timeout_seconds;
using card::GptError;

namespace {

constexpr std::uint64_t gib = std::uint64_t{1} << 30;

auto counter_guids() {
    return [n = std::uint8_t{0}]() mutable {
        card::Guid g{};
        g.fill(std::byte{++n});
        return g;
    };
}

auto plan(std::uint64_t bytes = 16 * gib) -> card::GptLayout {
    return card::plan_card_layout(bytes, {}, counter_guids()).value();
}

// The primary table as a disk would hold it.
auto primary(const card::GptLayout& l) -> std::vector<std::byte> {
    return card::encode_gpt(l).value().primary;
}

class FakeEfi final : public helm::EfiVariables {
public:
    auto read(std::string_view name)
        -> std::expected<std::optional<std::vector<std::byte>>, helm::EfiError> override {
        const auto it = vars.find(std::string{name});
        return it == vars.end() ? std::optional<std::vector<std::byte>>{}
                                : std::optional{it->second};
    }
    auto write(std::string_view name, std::span<const std::byte> data)
        -> std::expected<void, helm::EfiError> override {
        vars[std::string{name}].assign(data.begin(), data.end());
        return {};
    }
    std::map<std::string, std::vector<std::byte>> vars;
};

auto byte_var(std::uint8_t v) -> std::vector<std::byte> {
    return {std::byte{v}};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(gpt, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(crc32_and_guids) {
    const std::string text = "123456789";
    const std::span bytes{reinterpret_cast<const std::byte*>(text.data()), text.size()};
    BOOST_TEST(card::crc32(bytes) == 0xCBF43926U);  // the standard check value
    const auto esp = card::parse_guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").value();
    BOOST_TEST((esp[0] == std::byte{0x28}));  // Data1 little-endian on disk
    BOOST_TEST((esp[8] == std::byte{0xBA}));  // Data4 as written
    BOOST_TEST(card::format_guid(esp) == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
    BOOST_TEST(!card::parse_guid("C12A7328F81F-11D2-BA4B-00A0C93EC93B0").has_value());
    BOOST_TEST(!card::parse_guid("G12A7328-F81F-11D2-BA4B-00A0C93EC93B").has_value());
}

BOOST_AUTO_TEST_CASE(the_layout_fits_the_card_and_aligns) {
    const auto l = plan();
    BOOST_TEST_REQUIRE(l.partitions.size() == 7U);
    const char* names[] = {"ak-esp",   "ak-root-a",       "ak-root-b", "ak-store",
                           "ak-state", "ak-provisioning", "ak-cache"};
    for (std::size_t i = 0; i < 7; ++i) {
        BOOST_TEST(l.partitions[i].name == names[i]);
        BOOST_TEST(l.partitions[i].first_lba % card::gpt_alignment == 0U);
        BOOST_TEST((l.partitions[i].last_lba + 1) % card::gpt_alignment == 0U);
    }
    BOOST_TEST((l.partitions[0].type == card::esp_type));
    BOOST_TEST((l.partitions[3].type == card::linux_data_type));
    BOOST_TEST(l.find("ak-store")->sectors() * card::sector_size >= helm::min_card_store_size);
    BOOST_TEST(l.find("ak-root-a")->sectors() * card::sector_size == 4 * gib);
    BOOST_TEST(l.find("ak-state")->sectors() * card::sector_size == 64 * (gib >> 10));
    BOOST_TEST(l.find("ak-provisioning")->sectors() * card::sector_size == gib >> 10);
    BOOST_TEST(l.partitions[6].last_lba < l.disk_sectors - card::gpt_primary_sectors);
    BOOST_TEST((card::plan_card_layout(13 * gib, {}, counter_guids()).error() ==
                GptError::disk_too_small));
}

BOOST_AUTO_TEST_CASE(the_table_round_trips_and_has_its_backup) {
    const auto l = plan();
    const auto img = card::encode_gpt(l).value();
    BOOST_TEST(img.primary.size() == card::gpt_primary_sectors * card::sector_size);
    BOOST_TEST(img.backup.size() == (card::gpt_primary_sectors - 1) * card::sector_size);
    BOOST_TEST(img.backup_lba == l.disk_sectors - (card::gpt_primary_sectors - 1));
    BOOST_TEST((img.primary[450] == std::byte{0xEE}));
    const auto back = card::decode_gpt(img.primary).value();
    BOOST_TEST(back.disk_sectors == l.disk_sectors);
    BOOST_TEST((back.disk == l.disk));
    BOOST_TEST((back.partitions == l.partitions));
    // The backup header names itself and the primary.
    ak::wire::Reader r{std::span{img.backup}.subspan(img.backup.size() - card::sector_size + 24)};
    BOOST_TEST(r.le64().value() == l.disk_sectors - 1);
    BOOST_TEST(r.le64().value() == 1U);
}

BOOST_AUTO_TEST_CASE(decoding_is_strict) {
    const auto good = primary(plan());
    auto bad = good;
    bad[450] = std::byte{0x83};
    BOOST_TEST((card::decode_gpt(bad).error() == GptError::bad_mbr));
    bad = good;
    bad[512] = std::byte{'X'};
    BOOST_TEST((card::decode_gpt(bad).error() == GptError::bad_signature));
    bad = good;
    bad[512 + 40] ^= std::byte{1};  // first usable LBA
    BOOST_TEST((card::decode_gpt(bad).error() == GptError::bad_header));
    bad = good;
    bad[512 + 56] ^= std::byte{1};  // the disk GUID
    BOOST_TEST((card::decode_gpt(bad).error() == GptError::bad_header_crc));
    bad = good;
    bad[1024 + 60] ^= std::byte{1};  // a name in the first entry
    BOOST_TEST((card::decode_gpt(bad).error() == GptError::bad_entries_crc));
    BOOST_TEST((card::decode_gpt(std::span{good}.first(4096)).error() == GptError::truncated));
    // Overlapping extents never decode, even with good CRCs.
    auto l = plan();
    l.partitions[1].first_lba = l.partitions[0].last_lba;
    BOOST_TEST((card::decode_gpt(primary(l)).error() == GptError::bad_entry));
    l = plan();
    l.partitions[0].name = "two words";
    BOOST_TEST((card::encode_gpt(l).error() == GptError::bad_entry));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(reinstall, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_store_is_kept_only_where_it_was) {
    const auto old = plan();
    auto again = card::plan_card_layout(16 * gib, {}, [] {
                     card::Guid g{};
                     g.fill(std::byte{0xEE});
                     return g;
                 }).value();
    BOOST_TEST_REQUIRE(card::keep_store(again, old).has_value());
    BOOST_TEST((again.find("ak-store")->unique == old.find("ak-store")->unique));
    BOOST_TEST((again.find("ak-state")->unique == old.find("ak-state")->unique));
    // A card installed before model profiles (no ak-provisioning, the
    // cache right after ak-state) keeps its store too: the new partition
    // goes after ak-state, where the old cache began.
    auto before_profiles = old;
    before_profiles.partitions.erase(before_profiles.partitions.begin() + 5);
    before_profiles.partitions.back().first_lba = old.find("ak-provisioning")->first_lba;
    auto fresh = plan();
    BOOST_TEST(card::keep_store(fresh, before_profiles).has_value());
    auto bigger = plan(32 * gib);
    BOOST_TEST((card::keep_store(bigger, old).error() == card::KeepStoreError::moved));
    auto none = old;
    none.partitions.erase(none.partitions.begin() + 3);
    auto p = plan();
    BOOST_TEST((card::keep_store(p, none).error() == card::KeepStoreError::no_store));
    // A table from before ak-state: refused, and the plan is unchanged.
    auto stateless = old;
    stateless.partitions.erase(stateless.partitions.begin() + 4);
    auto q = plan();
    const auto before = q;
    BOOST_TEST((card::keep_store(q, stateless).error() == card::KeepStoreError::no_state));
    BOOST_TEST((q.partitions == before.partitions));
    auto shifted = old;
    shifted.partitions[4].last_lba -= card::gpt_alignment;
    auto r = plan();
    BOOST_TEST((card::keep_store(r, shifted).error() == card::KeepStoreError::state_moved));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(boot_entries, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(slots_go_first_and_http_boot_stays_last) {
    FakeEfi efi;
    // The card UEFI's own entries: 0000 HTTP Boot, 0001 a shell.
    const helm::HardDriveNode none{};
    efi.vars["Boot0000"] = helm::encode_load_option(1, "UEFI HTTPv4", none, "\\x");
    efi.vars["Boot0001"] = helm::encode_load_option(1, "EFI Shell", none, "\\y");
    efi.vars["BootOrder"] = helm::encode_boot_order(std::vector<std::uint16_t>{1, 0});
    const auto l = plan();
    const auto e = card::install_boot_entries(efi, l).value();
    BOOST_TEST(e.a == 2);
    BOOST_TEST(e.b == 3);
    BOOST_TEST(helm::parse_boot_order(efi.vars.at("BootOrder")).value() ==
               (std::vector<std::uint16_t>{2, 3, 1, 0}));
    const auto a = helm::parse_load_option(efi.vars.at("Boot0002")).value();
    BOOST_TEST(a.description == "ak-card-a");
    BOOST_TEST(a.active());
    // HD node (42 bytes) + file path ("\EFI\ak\card-a.efi": 4 + 2 * 19) + end (4).
    BOOST_TEST(a.file_path_length == 42 + 42 + 4);
    // The HD node names the ESP: partition 1, its start, size and GUID.
    const auto& raw = efi.vars.at("Boot0002");
    const std::size_t paths = 6 + (2 * (a.description.size() + 1));
    ak::wire::Reader r{std::span{raw}.subspan(paths + 4)};
    BOOST_TEST(r.le32().value() == 1U);
    BOOST_TEST(r.le64().value() == l.partitions[0].first_lba);
    BOOST_TEST(r.le64().value() == l.partitions[0].sectors());
    // helm's slot switcher finds what the installer wrote.
    efi.vars["BootCurrent"] = efi.vars["BootOrder"];
    efi.vars["BootCurrent"].resize(2);
    helm::CardBootControl control{efi};
    const auto st = control.read().value();
    BOOST_TEST(st.entry_a == 2);
    BOOST_TEST((st.primary == ak::proto::CardSlot::a));
    // A reinstall reuses the entries instead of adding more.
    BOOST_TEST(card::install_boot_entries(efi, plan()).value().a == 2);
    BOOST_TEST(helm::parse_boot_order(efi.vars.at("BootOrder")).value().size() == 4U);
    BOOST_TEST(!efi.vars.contains("Boot0004"));
}

BOOST_AUTO_TEST_CASE(a_card_with_no_boot_order_gets_one) {
    FakeEfi efi;
    const auto e = card::install_boot_entries(efi, plan()).value();
    BOOST_TEST(helm::parse_boot_order(efi.vars.at("BootOrder")).value() ==
               (std::vector<std::uint16_t>{e.a, e.b}));
}

BOOST_AUTO_TEST_SUITE_END()

// .kiro/specs/helm-kvm-guests/ task 10b: the same pieces for a kvm host's
// helm disk (ak-host-install).
BOOST_AUTO_TEST_SUITE(helm_disk, *boost::unit_test::timeout(unit_timeout_seconds))

auto helm_plan(std::uint64_t bytes = 32 * gib) -> card::GptLayout {
    return card::plan_helm_disk_layout(bytes, {}, counter_guids()).value();
}

BOOST_AUTO_TEST_CASE(the_layout_fits_two_slots_on_the_esp) {
    const auto l = helm_plan();
    BOOST_TEST_REQUIRE(l.partitions.size() == 4U);
    const char* names[] = {"ak-helm-esp", "ak-helm-store", "ak-helm-state", "ak-helm-cache"};
    for (std::size_t i = 0; i < 4; ++i) {
        BOOST_TEST(l.partitions[i].name == names[i]);
        BOOST_TEST(l.partitions[i].first_lba % card::gpt_alignment == 0U);
    }
    BOOST_TEST((l.partitions[0].type == card::esp_type));
    BOOST_TEST((l.partitions[1].type == card::linux_data_type));
    // Two slots of two largest images, and one more being written.
    BOOST_TEST(l.find("ak-helm-esp")->sectors() * card::sector_size >=
               5 * ak::proto::max_host_image_size);
    BOOST_TEST(l.find("ak-helm-store")->sectors() * card::sector_size >=
               helm::min_helm_disk_store_size);
    BOOST_TEST((card::plan_helm_disk_layout(8 * gib, {}, counter_guids()).error() ==
                GptError::disk_too_small));
    // The table it writes decodes to the same plan, and helm finds the
    // names it looks for.
    BOOST_TEST((card::decode_gpt(primary(l)).value().partitions == l.partitions));
}

BOOST_AUTO_TEST_CASE(the_store_is_kept_by_the_helm_disk_names) {
    const auto old = helm_plan();
    auto again = card::plan_helm_disk_layout(32 * gib, {}, [] {
                     card::Guid g{};
                     g.fill(std::byte{0xEE});
                     return g;
                 }).value();
    BOOST_TEST_REQUIRE(card::keep_store(again, old, card::helm_disk_profile).has_value());
    BOOST_TEST((again.find("ak-helm-store")->unique == old.find("ak-helm-store")->unique));
    BOOST_TEST((again.find("ak-helm-state")->unique == old.find("ak-helm-state")->unique));
    // A card's table is not a helm disk's.
    auto p = helm_plan();
    BOOST_TEST((card::keep_store(p, plan(), card::helm_disk_profile).error() ==
                card::KeepStoreError::no_store));
}

BOOST_AUTO_TEST_CASE(host_entries_go_first_and_pxe_stays_after) {
    FakeEfi efi;
    const helm::HardDriveNode none{};
    efi.vars["Boot0000"] = helm::encode_load_option(1, "Integrated NIC 1 PXE", none, "\\x");
    efi.vars["Boot0001"] = helm::encode_load_option(1, "UEFI HTTPv6", none, "\\y");
    efi.vars["BootOrder"] = helm::encode_boot_order(std::vector<std::uint16_t>{0, 1});
    const auto l = helm_plan();
    const auto e = card::install_boot_entries(efi, l, card::helm_disk_profile).value();
    BOOST_TEST(helm::parse_boot_order(efi.vars.at("BootOrder")).value() ==
               (std::vector<std::uint16_t>{e.a, e.b, 0, 1}));
    const auto a = helm::parse_load_option(efi.vars.at(helm::boot_option_name(e.a))).value();
    BOOST_TEST(a.description == "ak-helm-a");
    // HD node (42 bytes) + file path ("\EFI\ak\hull-a.efi": 4 + 2 * 19) + end (4).
    BOOST_TEST(a.file_path_length == 42 + 42 + 4);
    // helm's disk updater finds what the installer wrote.
    efi.vars["BootCurrent"] = efi.vars["BootOrder"];
    efi.vars["BootCurrent"].resize(2);
    helm::CardBootControl control{efi, helm::helm_slot_entries};
    const auto st = control.read().value();
    BOOST_TEST(st.entry_b == e.b);
    BOOST_TEST((st.running == ak::proto::CardSlot::a));
    // The card's entries are not the host's: a card switcher finds none.
    helm::CardBootControl card_control{efi};
    BOOST_TEST((card_control.read().error() == helm::BootControlError::no_entries));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(reported_facts, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(secure_boot_needs_enforcing_and_user_mode) {
    FakeEfi efi;
    BOOST_TEST(!helm::read_secure_boot(efi).has_value());
    efi.vars["SecureBoot"] = byte_var(1);
    efi.vars["SetupMode"] = byte_var(0);
    BOOST_TEST(helm::read_secure_boot(efi).value());
    efi.vars["SetupMode"] = byte_var(1);  // keys not enrolled yet
    BOOST_TEST(!helm::read_secure_boot(efi).value());
    efi.vars["SetupMode"] = byte_var(0);
    efi.vars["SecureBoot"] = byte_var(0);
    BOOST_TEST(!helm::read_secure_boot(efi).value());
}

BOOST_AUTO_TEST_CASE(the_debug_image_is_marked_on_its_command_line) {
    BOOST_TEST(helm::cmdline_debug("ro panic=10 ak.debug dm-mod.create=\"x\"\n"));
    BOOST_TEST(helm::cmdline_debug("ak.debug"));
    BOOST_TEST(!helm::cmdline_debug("ro ak.debugger panic=10\n"));
    BOOST_TEST(!helm::cmdline_debug(""));
}

BOOST_AUTO_TEST_CASE(harbor_card_facts_carry_both) {
    const auto f =
        helm::parse_card_facts("mode dpu\ncrypto yes\nsecure_boot yes\ndebug_image no\n").value();
    BOOST_TEST(f.secure_boot);
    BOOST_TEST(!f.debug_image);
    BOOST_TEST(!helm::parse_card_facts("mode dpu\nsecure_boot maybe\n").has_value());
    helm::CardGate gate;
    gate.facts = f;
    gate.facts->model = ak::proto::identity_text("MBF2H332A");
    gate.facts->psid = ak::proto::identity_text("MT_0000000375");
    gate.facts->serial = ak::proto::identity_text("MT2101X00001");
    const auto id = gate.identity(ak::proto::CardUse::combined).value();
    BOOST_TEST((id.flags == (ak::proto::card_crypto | ak::proto::card_secure_boot)));
}

BOOST_AUTO_TEST_SUITE_END()
