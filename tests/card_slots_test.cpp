// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 6: the card's eMMC slots.
// The boot variable parsers, slot switching through BootNext and
// BootOrder, the layout found from sysfs, the slot writer on scratch
// files, and the update rules: write the inactive slot only, re-arm an
// image already written, never overwrite the proven slot while the
// running one is on trial, and promote only on keep_image within the
// trial time.

#define BOOST_TEST_MODULE card_slots_test
#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <openssl/sha.h>

#include "common/wire.hpp"
#include "helm/card_slots.hpp"
#include "helm/efi_vars.hpp"
#include "helm/flash.hpp"
#include "helm/host_boot.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"
#include "proto/boot_image.hpp"
#include "proto/card_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace helm = ak::helm;
namespace proto = ak::proto;
namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using helm::CardUpdateResult;
using proto::CardSlot;
using std::chrono::seconds;

namespace {

constexpr std::uint64_t server = 7;
constexpr std::byte good_sig{0x5A};

struct FakeVerifier final : helm::RecordVerifier {
    [[nodiscard]] auto verify(std::span<const std::byte> /*message*/,
                              std::span<const std::byte, proto::ed25519_signature_size> sig,
                              std::uint16_t key_id) const -> bool override {
        return key_id == 1 && std::ranges::all_of(sig, [](std::byte b) { return b == good_sig; });
    }
};

using EfiMap = std::map<std::string, std::vector<std::byte>>;

class FakeEfi final : public helm::EfiVariables {
public:
    explicit FakeEfi(EfiMap v) : vars{std::move(v)} {}
    auto read(std::string_view name)
        -> std::expected<std::optional<std::vector<std::byte>>, helm::EfiError> override {
        if (fail_reads) {
            return std::unexpected(helm::EfiError::io);
        }
        const auto it = vars.find(std::string{name});
        if (it == vars.end()) {
            return std::optional<std::vector<std::byte>>{};
        }
        return std::optional{it->second};
    }
    auto write(std::string_view name, std::span<const std::byte> data)
        -> std::expected<void, helm::EfiError> override {
        if (fail_writes) {
            return std::unexpected(helm::EfiError::io);
        }
        vars[std::string{name}].assign(data.begin(), data.end());
        return {};
    }
    EfiMap vars;
    bool fail_reads{false};
    bool fail_writes{false};
};

auto u16(std::uint16_t v) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.le16(v);
    return out;
}

auto load_option(std::string_view description, std::uint32_t attributes = 1, std::size_t path = 4)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.le32(attributes);
    w.le16(static_cast<std::uint16_t>(path));
    for (const char c : description) {
        w.le16(static_cast<std::uint16_t>(c));
    }
    w.le16(0);
    for (std::size_t i = 0; i < path; ++i) {
        w.u8(0x7F);
    }
    return out;
}

auto number(const std::vector<std::byte>& b) -> std::uint16_t {
    return helm::parse_boot_number(b).value();
}

auto order(const std::vector<std::byte>& b) -> std::vector<std::uint16_t> {
    return helm::parse_boot_order(b).value();
}

// The installer's entries: 0003 = slot A, 0005 = slot B, 0001 = the card
// UEFI's own (the out-of-band HTTP Boot entry) between them.
auto card_vars(std::uint16_t current = 3, std::vector<std::uint16_t> boot_order = {3, 1, 5})
    -> EfiMap {
    EfiMap vars;
    vars["Boot0001"] = load_option("UEFI HTTPv4 (MAC:0c42a1000001)");
    vars["Boot0003"] = load_option("ak-card-a");
    vars["Boot0005"] = load_option("ak-card-b");
    vars["BootOrder"] = helm::encode_boot_order(boot_order);
    vars["BootCurrent"] = u16(current);
    return vars;
}

auto digest_of(std::span<const std::byte> b) -> proto::ImageDigest {
    proto::ImageDigest d{};
    SHA256(reinterpret_cast<const unsigned char*>(b.data()), b.size(),
           reinterpret_cast<unsigned char*>(d.data()));
    return d;
}

// A card image: UKIs of `seed`-derived bytes and an 8 KiB root.
auto card_image(std::uint8_t seed) -> std::vector<std::byte> {
    proto::CardImageHeader h{.flags = 0,
                             .uki_a_size = 100,
                             .uki_b_size = 100,
                             .root_size = 2 * proto::card_root_block,
                             .hash_offset = proto::card_root_block,
                             .root_hash = {}};
    h.root_hash.fill(std::byte{seed});
    auto out = proto::encode_card_image_header(h).value();
    for (std::size_t i = 0; i < 200 + (2 * proto::card_root_block); ++i) {
        out.push_back(static_cast<std::byte>((i * 7 + seed) & 0xFF));
    }
    // Mark the parts so a test can tell which landed where.
    out[proto::card_image_header_size] = std::byte{'A'};
    out[proto::card_image_header_size + 100] = std::byte{'B'};
    return out;
}

auto descriptor(std::span<const std::byte> img, std::uint64_t version) -> std::vector<std::byte> {
    proto::HostImage h{.key_id = 1,
                       .image_version = version,
                       .size = img.size(),
                       .kind = proto::HostImageKind::card,
                       .digest = digest_of(img),
                       .signature = {}};
    h.signature.fill(good_sig);
    return proto::encode_host_image(h).value();
}

class FakeStorage final : public helm::CardSlotStorage {
public:
    auto write_root(CardSlot slot, std::span<const std::byte> root)
        -> std::expected<void, helm::SlotWriteError> override {
        if (fail) {
            return std::unexpected(helm::SlotWriteError::io);
        }
        roots[slot].assign(root.begin(), root.end());
        return {};
    }
    auto write_uki(CardSlot slot, std::span<const std::byte> uki)
        -> std::expected<void, helm::SlotWriteError> override {
        ukis[slot].assign(uki.begin(), uki.end());
        return {};
    }
    std::map<CardSlot, std::vector<std::byte>> roots;
    std::map<CardSlot, std::vector<std::byte>> ukis;
    bool fail{false};
};

struct Fixture {
    using Clock = helm::CardUpdater::Clock;

    explicit Fixture(EfiMap v = card_vars()) : efi{std::move(v)} {
        auto a = helm::SoftwareStoreAnchor::ephemeral();
        BOOST_REQUIRE(a.has_value());
        anchor = std::move(*a);
        reopen();
    }

    // As after a card reboot: the same eMMC, the boot variables as left.
    auto reopen() -> void {
        updater.reset();
        store.reset();
        auto s = helm::SealedStore::open(flash, *anchor);
        BOOST_REQUIRE(s.has_value());
        store = std::make_unique<helm::SealedStore>(std::move(*s));
        updater = std::make_unique<helm::CardUpdater>(
            store.get(), control, storage,
            [this](const proto::HostImage& image, objstore::ObjectStore::Clock::time_point)
                -> std::expected<std::vector<std::byte>, objstore::FetchError> {
                ++fetches;
                const auto it = layer.find(image.digest);
                if (it == layer.end()) {
                    return std::unexpected(objstore::FetchError::not_found);
                }
                return it->second;
            },
            seconds{300});
        BOOST_REQUIRE(updater->boot(now).has_value());
    }

    // The card's next boot: BootNext if set (and consumed), else the first
    // ak-card entry of BootOrder.
    auto reboot() -> void {
        std::uint16_t next = 0;
        if (const auto it = efi.vars.find("BootNext"); it != efi.vars.end()) {
            next = number(it->second);
            efi.vars.erase(it);
        } else {
            for (const auto n : order(efi.vars.at("BootOrder"))) {
                if (n == 3 || n == 5) {
                    next = n;
                    break;
                }
            }
        }
        efi.vars["BootCurrent"] = u16(next);
        reopen();
    }

    auto offer(std::span<const std::byte> img, std::uint64_t version) -> CardUpdateResult {
        layer[digest_of(img)].assign(img.begin(), img.end());
        return updater->apply(descriptor(img, version), {});
    }

    FakeEfi efi;
    helm::CardBootControl control{efi};
    FakeStorage storage;
    helm::MemoryFlash flash{std::uint64_t{32} << 20};
    std::unique_ptr<helm::SoftwareStoreAnchor> anchor;
    std::unique_ptr<helm::SealedStore> store;
    std::unique_ptr<helm::CardUpdater> updater;
    std::map<proto::ImageDigest, std::vector<std::byte>> layer;
    int fetches{0};
    Clock::time_point now{Clock::time_point{} + std::chrono::hours{1}};
};

struct Scratch {
    fs::path dir;
    Scratch() {
        std::string tmpl = (fs::temp_directory_path() / "card_slots_test.XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        dir = tmpl;
    }
    ~Scratch() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    Scratch(const Scratch&) = delete;
    auto operator=(const Scratch&) -> Scratch& = delete;
};

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p, std::ios::binary};
    return {std::istreambuf_iterator<char>{in}, {}};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(efi_vars, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(load_options_parse_strictly) {
    const auto o = helm::parse_load_option(load_option("ak-card-a")).value();
    BOOST_TEST(o.description == "ak-card-a");
    BOOST_TEST(o.active());
    BOOST_TEST(o.file_path_length == 4U);
    BOOST_TEST(!helm::parse_load_option(load_option("x", 0)).value().active());
    auto truncated = load_option("ak-card-a");
    truncated.pop_back();
    BOOST_TEST((helm::parse_load_option(truncated).error() == helm::EfiError::truncated));
    auto unterminated = load_option("ak", 1, 0);
    unterminated.resize(unterminated.size() - 2);
    BOOST_TEST((helm::parse_load_option(unterminated).error() == helm::EfiError::unterminated));
    BOOST_TEST((helm::parse_load_option(load_option("a\tb")).error() == helm::EfiError::bad_text));
    BOOST_TEST((helm::parse_load_option(load_option(std::string(129, 'x'))).error() ==
                helm::EfiError::too_long));
    BOOST_TEST(
        (helm::parse_load_option(std::vector<std::byte>(5)).error() == helm::EfiError::truncated));
}

BOOST_AUTO_TEST_CASE(boot_order_and_numbers) {
    const std::vector<std::uint16_t> o{3, 1, 0xABCD};
    BOOST_TEST(order(helm::encode_boot_order(o)) == o);
    BOOST_TEST(helm::parse_boot_order({}).value().empty());
    BOOST_TEST(
        (helm::parse_boot_order(std::vector<std::byte>(3)).error() == helm::EfiError::odd_length));
    BOOST_TEST(
        (helm::parse_boot_order(std::vector<std::byte>(1026)).error() == helm::EfiError::too_long));
    BOOST_TEST(number(u16(0x0102)) == 0x0102);
    BOOST_TEST(
        (helm::parse_boot_number(std::vector<std::byte>(1)).error() == helm::EfiError::truncated));
    BOOST_TEST(
        (helm::parse_boot_number(std::vector<std::byte>(4)).error() == helm::EfiError::too_long));
    BOOST_TEST(helm::boot_option_name(0x00AB) == "Boot00AB");
}

BOOST_AUTO_TEST_CASE(efivarfs_files_carry_the_attributes_word) {
    Scratch s;
    helm::EfivarfsVariables vars{s.dir};
    BOOST_TEST(!vars.read("BootNext").value().has_value());
    BOOST_TEST_REQUIRE(vars.write("BootNext", u16(5)).has_value());
    const auto raw = slurp(s.dir / ("BootNext-" + std::string{helm::efi_global_guid}));
    BOOST_TEST(raw.size() == 6U);
    BOOST_TEST(raw[0] == 0x07);
    BOOST_TEST(number(*vars.read("BootNext").value()) == 5);
    std::ofstream{s.dir / ("Bad-" + std::string{helm::efi_global_guid})} << "ab";
    BOOST_TEST((vars.read("Bad").error() == helm::EfiError::truncated));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(boot_control, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_slots_are_found_by_their_entries) {
    FakeEfi efi{card_vars(5, {5, 1, 3})};
    helm::CardBootControl c{efi};
    const auto s = c.read().value();
    BOOST_TEST(s.entry_a == 3);
    BOOST_TEST(s.entry_b == 5);
    BOOST_TEST((s.running == CardSlot::b));
    BOOST_TEST((s.primary == CardSlot::b));
}

BOOST_AUTO_TEST_CASE(promotion_swaps_only_the_two_slots) {
    FakeEfi efi{card_vars(5)};
    helm::CardBootControl c{efi};
    auto s = c.read().value();
    BOOST_TEST((s.primary == CardSlot::a));
    BOOST_TEST_REQUIRE(c.make_primary(s, CardSlot::b).has_value());
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{5, 1, 3}));
    BOOST_TEST((s.primary == CardSlot::b));
    BOOST_TEST_REQUIRE(c.arm_next(s, CardSlot::a).has_value());
    BOOST_TEST(number(efi.vars.at("BootNext")) == 3);
}

BOOST_AUTO_TEST_CASE(missing_inactive_and_foreign_entries_are_refused) {
    FakeEfi efi{card_vars()};
    efi.vars.erase("Boot0005");
    BOOST_TEST((helm::CardBootControl{efi}.read().error() == helm::BootControlError::no_entries));
    efi.vars = card_vars();
    efi.vars["Boot0005"] = load_option("ak-card-b", 0);
    BOOST_TEST((helm::CardBootControl{efi}.read().error() == helm::BootControlError::no_entries));
    efi.vars = card_vars(1);
    BOOST_TEST((helm::CardBootControl{efi}.read().error() == helm::BootControlError::foreign_boot));
    efi.vars = card_vars();
    efi.vars["BootOrder"] = std::vector<std::byte>(3);
    BOOST_TEST((helm::CardBootControl{efi}.read().error() == helm::BootControlError::efi));
    efi.vars = card_vars();
    efi.fail_reads = true;
    BOOST_TEST((helm::CardBootControl{efi}.read().error() == helm::BootControlError::efi));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(layout, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(partitions_are_found_by_name) {
    Scratch s;
    auto add = [&](const std::string& dev, const std::string& label, std::uint64_t sectors) {
        fs::create_directories(s.dir / dev);
        std::ofstream{s.dir / dev / "uevent"} << "MAJOR=179\nDEVNAME=" << dev
                                              << "\nDEVTYPE=partition\nPARTNAME=" << label << "\n";
        std::ofstream{s.dir / dev / "size"} << sectors << "\n";
    };
    fs::create_directories(s.dir / "mmcblk0");
    std::ofstream{s.dir / "mmcblk0" / "uevent"} << "DEVNAME=mmcblk0\nDEVTYPE=disk\n";
    add("mmcblk0p1", "ak-esp", 524288);
    add("mmcblk0p2", "ak-root-a", 4194304);
    add("mmcblk0p3", "ak-root-b", 4194304);
    add("mmcblk0p4", "ak-store", 4194304);
    add("mmcblk0p5", "ak-state", 131072);
    const auto missing = helm::find_card_layout(s.dir, "/dev");
    BOOST_TEST((missing.error().error == helm::LayoutError::missing_partition));
    BOOST_TEST(missing.error().label == "ak-cache");
    add("mmcblk0p6", "ak-cache", 8388608);
    const auto l = helm::find_card_layout(s.dir, "/dev").value();
    BOOST_TEST(l.root(CardSlot::b).device == fs::path{"/dev/mmcblk0p3"});
    BOOST_TEST(l.store.size == (std::uint64_t{2} << 30));
    BOOST_TEST(l.state.device == fs::path{"/dev/mmcblk0p5"});
    add("mmcblk0p4", "ak-store", 4194303);
    BOOST_TEST((helm::find_card_layout(s.dir, "/dev").error().error ==
                helm::LayoutError::store_too_small));
    add("mmcblk0p4", "ak-store", 4194304);
    add("sda1", "ak-root-a", 4194304);
    BOOST_TEST((helm::find_card_layout(s.dir, "/dev").error().error ==
                helm::LayoutError::duplicate_partition));
    BOOST_TEST((helm::find_card_layout(s.dir / "none", "/dev").error().error ==
                helm::LayoutError::unreadable));
}

BOOST_AUTO_TEST_CASE(the_emmc_writer_writes_and_reads_back) {
    Scratch s;
    const auto part = s.dir / "root-b";
    std::ofstream{part} << std::string(16384, '\0');
    helm::CardLayout layout;
    layout.root_b = {.device = part, .size = 16384};
    layout.root_a = {.device = s.dir / "root-a", .size = 4096};
    fs::create_directories(s.dir / "esp");
    helm::EmmcSlotStorage storage{layout, s.dir / "esp", false};
    const std::vector<std::byte> root(8192, std::byte{0x42});
    BOOST_TEST_REQUIRE(storage.write_root(CardSlot::b, root).has_value());
    BOOST_TEST(slurp(part).substr(0, 8192) == std::string(8192, '\x42'));
    BOOST_TEST((storage.write_root(CardSlot::a, root).error() == helm::SlotWriteError::too_large));
    const std::vector<std::byte> uki(300, std::byte{'U'});
    BOOST_TEST_REQUIRE(storage.write_uki(CardSlot::b, uki).has_value());
    BOOST_TEST(slurp(s.dir / "esp" / "EFI/ak/card-b.efi") == std::string(300, 'U'));
    BOOST_TEST(!fs::exists(s.dir / "esp" / "EFI/ak/card-b.efi.new"));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(updates, Fixture, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(an_image_goes_to_the_inactive_slot_and_waits_for_a_power_cycle) {
    const auto img = card_image(1);
    BOOST_TEST((offer(img, 1) == CardUpdateResult::written));
    BOOST_TEST(storage.roots.count(CardSlot::a) == 0U);
    BOOST_TEST(storage.roots.at(CardSlot::b).size() == 2 * proto::card_root_block);
    // Slot B's own UKI: its command line names ak-root-b.
    BOOST_TEST((storage.ukis.at(CardSlot::b).front() == std::byte{'B'}));
    BOOST_TEST(number(efi.vars.at("BootNext")) == 5);
    // Nothing moved: still running A, which is still the primary.
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{3, 1, 5}));
    const auto st = updater->status().value();
    BOOST_TEST((st.running == CardSlot::a));
    BOOST_TEST(!st.trial);
    BOOST_TEST((st.fallback == CardSlot::b));
}

BOOST_AUTO_TEST_CASE(keep_image_within_the_trial_promotes_the_new_slot) {
    const auto img = card_image(1);
    BOOST_TEST_REQUIRE((offer(img, 1) == CardUpdateResult::written));
    reboot();
    auto st = updater->status().value();
    BOOST_TEST((st.running == CardSlot::b));
    BOOST_TEST(st.trial);
    // While B is on trial, A is the only proven slot: nothing overwrites it.
    BOOST_TEST((offer(card_image(2), 2) == CardUpdateResult::on_trial));
    BOOST_TEST(storage.roots.count(CardSlot::a) == 0U);
    // A digest that is no slot's is left for the hull image cache.
    BOOST_TEST(!updater->keep(digest_of(card_image(9)), now).has_value());
    BOOST_TEST(updater->keep(digest_of(img), now + seconds{299}).value());
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{5, 1, 3}));
    BOOST_TEST(!updater->status()->trial);
    // Re-sent: a no-op.
    BOOST_TEST(updater->keep(digest_of(img), now + seconds{900}).value());
    reboot();
    BOOST_TEST((updater->status()->running == CardSlot::b));
    BOOST_TEST(!updater->status()->trial);
}

BOOST_AUTO_TEST_CASE(a_slot_not_kept_in_time_falls_back_on_the_next_boot) {
    const auto img = card_image(1);
    BOOST_TEST_REQUIRE((offer(img, 1) == CardUpdateResult::written));
    reboot();
    BOOST_TEST(!updater->keep(digest_of(img), now + seconds{301}).value());
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{3, 1, 5}));
    reboot();
    BOOST_TEST((updater->status()->running == CardSlot::a));
    BOOST_TEST(!updater->status()->trial);
    // The controller retries: B already holds the image, so it is only
    // armed again, without a fetch or a write.
    const auto fetched = fetches;
    storage.roots.clear();
    BOOST_TEST((offer(img, 1) == CardUpdateResult::rearmed));
    BOOST_TEST(fetches == fetched);
    BOOST_TEST(storage.roots.empty());
    BOOST_TEST(number(efi.vars.at("BootNext")) == 5);
}

BOOST_AUTO_TEST_CASE(the_running_image_is_left_alone) {
    const auto img = card_image(1);
    BOOST_TEST_REQUIRE((offer(img, 1) == CardUpdateResult::written));
    reboot();
    BOOST_TEST_REQUIRE(updater->keep(digest_of(img), now).value());
    BOOST_TEST((offer(img, 1) == CardUpdateResult::current));
}

BOOST_AUTO_TEST_CASE(bad_bytes_never_reach_a_slot) {
    auto img = card_image(1);
    // The boot layer serves other bytes than the descriptor names.
    layer[digest_of(img)] = card_image(2);
    BOOST_TEST((updater->apply(descriptor(img, 1), {}) == CardUpdateResult::digest_mismatch));
    // Signed, but not a card image.
    const std::vector<std::byte> junk(5000, std::byte{1});
    BOOST_TEST((offer(junk, 1) == CardUpdateResult::bad_image));
    // Not in the boot layer.
    BOOST_TEST(
        (updater->apply(descriptor(card_image(3), 1), {}) == CardUpdateResult::fetch_failed));
    BOOST_TEST(storage.roots.empty());
    BOOST_TEST(efi.vars.count("BootNext") == 0U);
}

BOOST_AUTO_TEST_CASE(a_failed_write_leaves_the_slot_unknown_and_unarmed) {
    BOOST_TEST_REQUIRE((offer(card_image(1), 1) == CardUpdateResult::written));
    efi.vars.erase("BootNext");
    storage.fail = true;
    BOOST_TEST((offer(card_image(2), 2) == CardUpdateResult::write_failed));
    BOOST_TEST(efi.vars.count("BootNext") == 0U);
    // Slot B no longer counts as holding image 1, here or after a reboot.
    BOOST_TEST(!updater->status()->fallback.has_value());
    reopen();
    BOOST_TEST(!updater->slot_image(CardSlot::b).has_value());
    storage.fail = false;
    BOOST_TEST((offer(card_image(1), 1) == CardUpdateResult::written));
}

BOOST_AUTO_TEST_CASE(boot_variables_that_do_not_read_stop_updates) {
    efi.vars.erase("BootCurrent");
    BOOST_TEST(!updater->boot(now).has_value());
    BOOST_TEST((offer(card_image(1), 1) == CardUpdateResult::not_booted));
    BOOST_TEST(!updater->keep(digest_of(card_image(1)), now).has_value());
    BOOST_TEST(!updater->status().has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(assignment, *boost::unit_test::timeout(unit_timeout_seconds))

// boot_image now carries card images; each keeper takes only its kind,
// so the host never boots a card image and vice versa.
BOOST_AUTO_TEST_CASE(keepers_take_only_their_kind) {
    FakeVerifier keys;
    const auto img = card_image(1);
    proto::BootImage b{.key_id = 1,
                       .server_id = server,
                       .assignment_version = 1,
                       .image = proto::decode_host_image(descriptor(img, 1)).value(),
                       .signature = {}};
    b.signature.fill(good_sig);
    const auto frame = proto::encode_boot_image(b).value();
    BOOST_TEST((proto::decode_boot_image(frame).value().image.kind == proto::HostImageKind::card));
    helm::BootImageKeeper hull{server, nullptr, &keys, &keys};
    helm::BootImageKeeper card{server, nullptr, &keys, &keys, proto::HostImageKind::card};
    BOOST_TEST((hull.offer(b, frame) == helm::PolicyVerdict::wrong_kind));
    BOOST_TEST((card.offer(b, frame) == helm::PolicyVerdict::kept));
    BOOST_TEST((card.kind() == proto::HostImageKind::card));
}

BOOST_AUTO_TEST_SUITE_END()
