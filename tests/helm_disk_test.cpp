// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 10: a kvm host's helm disk. Its
// layout from sysfs, the slot writer on a scratch ESP, and the update
// rules: a hull image and a helm guest image go together to the inactive
// slot, an unchanged pair is only armed again, the proven slot is never
// overwritten while the running one is on trial, and a slot is promoted
// only once keep_image has named both of its images within the trial.

#define BOOST_TEST_MODULE helm_disk_test
#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <unistd.h>

#include <array>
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
#include "helm/helm_disk.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace helm = ak::helm;
namespace proto = ak::proto;
namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using helm::DiskSlot;
using helm::DiskUpdateResult;
using std::chrono::seconds;
using Bytes = std::vector<std::byte>;

namespace {

using EfiMap = std::map<std::string, Bytes>;

class FakeEfi final : public helm::EfiVariables {
public:
    explicit FakeEfi(EfiMap v) : vars{std::move(v)} {}
    auto read(std::string_view name)
        -> std::expected<std::optional<Bytes>, helm::EfiError> override {
        const auto it = vars.find(std::string{name});
        if (it == vars.end()) {
            return std::optional<Bytes>{};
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
    bool fail_writes{false};
};

auto u16(std::uint16_t v) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    w.le16(v);
    return out;
}

auto load_option(std::string_view description) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    w.le32(1);  // active
    w.le16(4);
    for (const char c : description) {
        w.le16(static_cast<std::uint16_t>(c));
    }
    w.le16(0);
    for (int i = 0; i < 4; ++i) {
        w.u8(0x7F);
    }
    return out;
}

auto order(const Bytes& b) -> std::vector<std::uint16_t> {
    return helm::parse_boot_order(b).value();
}

// The installer's entries: 0002 = slot A, 0004 = slot B, 0000 = the
// host's own PXE entry, last.
auto host_vars() -> EfiMap {
    EfiMap vars;
    vars["Boot0000"] = load_option("Integrated NIC 1 Port 1 PXE IPv6");
    vars["Boot0002"] = load_option("ak-helm-a");
    vars["Boot0004"] = load_option("ak-helm-b");
    vars["BootOrder"] = helm::encode_boot_order(std::vector<std::uint16_t>{2, 4, 0});
    vars["BootCurrent"] = u16(2);
    return vars;
}

auto digest_of(std::span<const std::byte> b) -> proto::ImageDigest {
    proto::ImageDigest d{};
    SHA256(reinterpret_cast<const unsigned char*>(b.data()), b.size(),
           reinterpret_cast<unsigned char*>(d.data()));
    return d;
}

auto image(char tag, std::uint8_t seed) -> Bytes {
    Bytes out(512, static_cast<std::byte>(seed));
    out[0] = static_cast<std::byte>(tag);
    return out;
}

auto descriptor(std::span<const std::byte> img, proto::HostImageKind kind, std::uint64_t version,
                proto::ServiceKind service = {}) -> Bytes {
    proto::HostImage h{.key_id = 1,
                       .image_version = version,
                       .size = img.size(),
                       .kind = kind,
                       .digest = digest_of(img),
                       .signature = {},
                       .service = service};
    h.signature.fill(std::byte{0x5A});
    return proto::encode_host_image(h).value();
}

struct Written {
    Bytes uki, guest, guest_descriptor, storage_vm, storage_vm_descriptor;
    std::array<Bytes, proto::max_service_vms> service_vm, service_vm_descriptor;
};

class FakeStorage final : public helm::HelmDiskStorage {
public:
    auto write_slot(DiskSlot slot, const helm::SlotPair& pair)
        -> std::expected<void, helm::SlotWriteError> override {
        if (fail) {
            return std::unexpected(helm::SlotWriteError::esp);
        }
        slots[slot] = {
            .uki = {pair.uki.begin(), pair.uki.end()},
            .guest = {pair.guest.begin(), pair.guest.end()},
            .guest_descriptor = {pair.guest_descriptor.begin(), pair.guest_descriptor.end()},
            .storage_vm = {pair.storage_vm.begin(), pair.storage_vm.end()},
            .storage_vm_descriptor = {pair.storage_vm_descriptor.begin(),
                                      pair.storage_vm_descriptor.end()},
            .service_vm = {},
            .service_vm_descriptor = {}};
        for (std::size_t i = 0; i < pair.service_vm.size(); ++i) {
            slots[slot].service_vm.at(i).assign(pair.service_vm.at(i).begin(),
                                                pair.service_vm.at(i).end());
            slots[slot].service_vm_descriptor.at(i).assign(pair.service_vm_descriptor.at(i).begin(),
                                                           pair.service_vm_descriptor.at(i).end());
        }
        return {};
    }
    std::map<DiskSlot, Written> slots;
    bool fail{false};
};

struct Scratch {
    fs::path dir;
    Scratch() {
        std::string tmpl = (fs::temp_directory_path() / "helm_disk_test.XXXXXX").string();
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

struct Fixture {
    using Clock = helm::HelmDiskUpdater::Clock;

    Fixture() : efi{host_vars()} {
        auto a = helm::SoftwareStoreAnchor::ephemeral();
        BOOST_REQUIRE(a.has_value());
        anchor = std::move(*a);
        reopen();
    }

    // As after a host power cycle: the same disk, the variables as left.
    auto reopen() -> void {
        updater.reset();
        store.reset();
        auto s = helm::SealedStore::open(flash, *anchor);
        BOOST_REQUIRE(s.has_value());
        store = std::make_unique<helm::SealedStore>(std::move(*s));
        updater = std::make_unique<helm::HelmDiskUpdater>(
            store.get(), control, storage,
            [this](const proto::HostImage& img, objstore::ObjectStore::Clock::time_point)
                -> std::expected<Bytes, objstore::FetchError> {
                ++fetches;
                const auto it = layer.find(img.digest);
                if (it == layer.end()) {
                    return std::unexpected(objstore::FetchError::not_found);
                }
                return it->second;
            },
            seconds{300});
        BOOST_REQUIRE(updater->boot(now).has_value());
    }

    // BootNext if set (and consumed), else the first slot in BootOrder.
    auto power_cycle() -> void {
        std::uint16_t next = 0;
        if (const auto it = efi.vars.find("BootNext"); it != efi.vars.end()) {
            next = helm::parse_boot_number(it->second).value();
            efi.vars.erase(it);
        } else {
            for (const auto n : order(efi.vars.at("BootOrder"))) {
                if (n == 2 || n == 4) {
                    next = n;
                    break;
                }
            }
        }
        efi.vars["BootCurrent"] = u16(next);
        reopen();
    }

    auto offer(std::span<const std::byte> uki, std::span<const std::byte> guest,
               std::uint64_t version = 1, std::span<const std::byte> storage_vm = {})
        -> DiskUpdateResult {
        layer[digest_of(uki)].assign(uki.begin(), uki.end());
        layer[digest_of(guest)].assign(guest.begin(), guest.end());
        Bytes sv;
        if (!storage_vm.empty()) {
            layer[digest_of(storage_vm)].assign(storage_vm.begin(), storage_vm.end());
            sv = descriptor(storage_vm, proto::HostImageKind::storage_vm, version);
        }
        return updater->apply(descriptor(uki, proto::HostImageKind::hull, version),
                              descriptor(guest, proto::HostImageKind::helm_guest, version), sv, {});
    }

    // The pair with a khold service VM image (`khold`, empty: none) and an
    // S3 one; `s3_service` is the service the S3 image's descriptor names.
    auto offer_services(std::span<const std::byte> uki, std::span<const std::byte> guest,
                        std::span<const std::byte> khold, std::span<const std::byte> s3,
                        proto::ServiceKind s3_service = proto::ServiceKind::s3_storage)
        -> DiskUpdateResult {
        layer[digest_of(uki)].assign(uki.begin(), uki.end());
        layer[digest_of(guest)].assign(guest.begin(), guest.end());
        const auto hull_d = descriptor(uki, proto::HostImageKind::hull, 1);
        const auto guest_d = descriptor(guest, proto::HostImageKind::helm_guest, 1);
        Bytes khold_d;
        Bytes s3_d;
        if (!khold.empty()) {
            layer[digest_of(khold)].assign(khold.begin(), khold.end());
            khold_d =
                descriptor(khold, proto::HostImageKind::service_vm, 1, proto::ServiceKind::khold);
        }
        if (!s3.empty()) {
            layer[digest_of(s3)].assign(s3.begin(), s3.end());
            s3_d = descriptor(s3, proto::HostImageKind::service_vm, 1, s3_service);
        }
        return updater->apply(
            helm::SlotDescriptors{
                .hull = hull_d, .guest = guest_d, .storage_vm = {}, .service_vm = {khold_d, s3_d}},
            {});
    }

    FakeEfi efi;
    helm::CardBootControl control{efi, helm::helm_slot_entries};
    FakeStorage storage;
    helm::MemoryFlash flash{std::uint64_t{32} << 20};
    std::unique_ptr<helm::SoftwareStoreAnchor> anchor;
    std::unique_ptr<helm::SealedStore> store;
    std::unique_ptr<helm::HelmDiskUpdater> updater;
    std::map<proto::ImageDigest, Bytes> layer;
    int fetches{0};
    Clock::time_point now{Clock::time_point{} + std::chrono::hours{1}};
};

}  // namespace

BOOST_AUTO_TEST_SUITE(layout, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(partitions_are_found_by_name) {
    Scratch s;
    auto add = [&](const std::string& dev, const std::string& label, std::uint64_t sectors) {
        fs::create_directories(s.dir / dev);
        std::ofstream{s.dir / dev / "uevent"} << "MAJOR=259\nDEVNAME=" << dev
                                              << "\nDEVTYPE=partition\nPARTNAME=" << label << "\n";
        std::ofstream{s.dir / dev / "size"} << sectors << "\n";
    };
    add("nvme0n1p1", "ak-helm-esp", 1048576);
    add("nvme0n1p2", "ak-helm-store", 4194304);
    add("nvme0n1p3", "ak-helm-state", 131072);
    // A card's layout is not a helm disk's.
    add("sda1", "ak-cache", 8388608);
    const auto missing = helm::find_helm_disk_layout(s.dir, "/dev");
    BOOST_TEST((missing.error().error == helm::LayoutError::missing_partition));
    BOOST_TEST(missing.error().label == "ak-helm-cache");
    add("nvme0n1p4", "ak-helm-cache", 8388608);
    const auto l = helm::find_helm_disk_layout(s.dir, "/dev").value();
    BOOST_TEST(l.esp.device == fs::path{"/dev/nvme0n1p1"});
    BOOST_TEST(l.store.size == (std::uint64_t{2} << 30));
    add("nvme0n1p2", "ak-helm-store", 4194303);
    BOOST_TEST((helm::find_helm_disk_layout(s.dir, "/dev").error().error ==
                helm::LayoutError::store_too_small));
    add("nvme0n1p2", "ak-helm-store", 4194304);
    add("nvme1n1p1", "ak-helm-esp", 1048576);
    BOOST_TEST((helm::find_helm_disk_layout(s.dir, "/dev").error().error ==
                helm::LayoutError::duplicate_partition));
}

BOOST_AUTO_TEST_CASE(a_slot_is_the_uki_with_its_extra_files) {
    Scratch s;
    helm::EspHelmDiskStorage storage{"/dev/null", s.dir, false};
    const Bytes uki(300, std::byte{'U'});
    const Bytes guest(200, std::byte{'G'});
    const Bytes desc(100, std::byte{'D'});
    BOOST_TEST_REQUIRE(
        storage.write_slot(DiskSlot::b, {.uki = uki, .guest = guest, .guest_descriptor = desc})
            .has_value());
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi") == std::string(300, 'U'));
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi.extra.d/helm-guest.raw") == std::string(200, 'G'));
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi.extra.d/helm-guest.raw.akhi.raw") ==
               std::string(100, 'D'));
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-b.efi.new"));
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-a.efi"));
    BOOST_TEST(helm::helm_slot_extra_dir(DiskSlot::a) == fs::path{"EFI/ak/hull-a.efi.extra.d"});
    // storage-vm-nvme task 6: with a storage VM image it is in the slot
    // too; a later write without one takes the old one out.
    const Bytes sv(150, std::byte{'S'});
    const Bytes sv_desc(100, std::byte{'E'});
    BOOST_TEST_REQUIRE(storage
                           .write_slot(DiskSlot::b, {.uki = uki,
                                                     .guest = guest,
                                                     .guest_descriptor = desc,
                                                     .storage_vm = sv,
                                                     .storage_vm_descriptor = sv_desc})
                           .has_value());
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi.extra.d/storage-vm.raw") == std::string(150, 'S'));
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi.extra.d/storage-vm.raw.akhi.raw") ==
               std::string(100, 'E'));
    BOOST_TEST_REQUIRE(
        storage.write_slot(DiskSlot::b, {.uki = uki, .guest = guest, .guest_descriptor = desc})
            .has_value());
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-b.efi.extra.d/storage-vm.raw"));
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-b.efi.extra.d/storage-vm.raw.akhi.raw"));
    BOOST_TEST(fs::exists(s.dir / "EFI/ak/hull-b.efi.extra.d/helm-guest.raw"));
    // hull-host-agent task 12e-2: each service VM image under its
    // service's name, where hull's service-vm-image default looks.
    const Bytes kh(120, std::byte{'K'});
    const Bytes kh_desc(100, std::byte{'k'});
    helm::SlotPair with{.uki = uki, .guest = guest, .guest_descriptor = desc};
    with.service_vm.at(0) = kh;
    with.service_vm_descriptor.at(0) = kh_desc;
    BOOST_TEST_REQUIRE(storage.write_slot(DiskSlot::b, with).has_value());
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi.extra.d/service-vm-khold.raw") ==
               std::string(120, 'K'));
    BOOST_TEST(slurp(s.dir / "EFI/ak/hull-b.efi.extra.d/service-vm-khold.raw.akhi.raw") ==
               std::string(100, 'k'));
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-b.efi.extra.d/service-vm-s3_storage.raw"));
    BOOST_TEST_REQUIRE(
        storage.write_slot(DiskSlot::b, {.uki = uki, .guest = guest, .guest_descriptor = desc})
            .has_value());
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-b.efi.extra.d/service-vm-khold.raw"));
    BOOST_TEST(!fs::exists(s.dir / "EFI/ak/hull-b.efi.extra.d/service-vm-khold.raw.akhi.raw"));
    BOOST_TEST(helm::service_vm_file(proto::ServiceKind::s3_storage) ==
               "service-vm-s3_storage.raw");
    BOOST_TEST(helm::helm_slot_service_vm_object(DiskSlot::a, proto::ServiceKind::khold) ==
               "helm.disk-slot-a.service-vm-khold");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(updates, Fixture, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_pair_goes_to_the_inactive_slot_and_waits_for_a_power_cycle) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    BOOST_TEST((offer(uki, guest) == DiskUpdateResult::written));
    BOOST_TEST(storage.slots.count(DiskSlot::a) == 0U);
    BOOST_TEST((storage.slots.at(DiskSlot::b).uki == uki));
    BOOST_TEST((storage.slots.at(DiskSlot::b).guest == guest));
    BOOST_TEST((storage.slots.at(DiskSlot::b).guest_descriptor ==
                descriptor(guest, proto::HostImageKind::helm_guest, 1)));
    BOOST_TEST(helm::parse_boot_number(efi.vars.at("BootNext")).value() == 4);
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{2, 4, 0}));
    const auto st = updater->status().value();
    BOOST_TEST((st.running == DiskSlot::a));
    BOOST_TEST(!st.trial);
    BOOST_TEST((st.fallback == DiskSlot::b));
}

BOOST_AUTO_TEST_CASE(promotion_needs_keep_image_for_both_images) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    BOOST_TEST_REQUIRE((offer(uki, guest) == DiskUpdateResult::written));
    power_cycle();
    auto st = updater->status().value();
    BOOST_TEST((st.running == DiskSlot::b));
    BOOST_TEST(st.trial);
    // While B is on trial, A is the only proven slot.
    BOOST_TEST((offer(image('U', 2), image('G', 2), 2) == DiskUpdateResult::on_trial));
    BOOST_TEST(storage.slots.count(DiskSlot::a) == 0U);
    BOOST_TEST(!updater->keep(digest_of(image('X', 9)), now).has_value());
    BOOST_TEST(updater->keep(digest_of(uki), now + seconds{10}).value());
    // Half kept: still on trial, BootOrder untouched.
    st = updater->status().value();
    BOOST_TEST(st.trial);
    BOOST_TEST(st.hull_kept);
    BOOST_TEST(!st.guest_kept);
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{2, 4, 0}));
    BOOST_TEST(updater->keep(digest_of(guest), now + seconds{299}).value());
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{4, 2, 0}));
    BOOST_TEST(!updater->status()->trial);
    power_cycle();
    BOOST_TEST((updater->status()->running == DiskSlot::b));
    BOOST_TEST(!updater->status()->trial);
}

BOOST_AUTO_TEST_CASE(a_slot_not_kept_in_time_falls_back) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    BOOST_TEST_REQUIRE((offer(uki, guest) == DiskUpdateResult::written));
    power_cycle();
    BOOST_TEST(updater->keep(digest_of(uki), now).value());
    BOOST_TEST(!updater->keep(digest_of(guest), now + seconds{301}).value());
    power_cycle();
    BOOST_TEST((updater->status()->running == DiskSlot::a));
    // Retried: B holds the pair, so it is armed again with no fetch.
    const auto fetched = fetches;
    storage.slots.clear();
    BOOST_TEST((offer(uki, guest) == DiskUpdateResult::rearmed));
    BOOST_TEST(fetches == fetched);
    BOOST_TEST(storage.slots.empty());
}

BOOST_AUTO_TEST_CASE(a_pair_that_differs_in_one_image_is_written_whole) {
    const auto uki = image('U', 1);
    BOOST_TEST_REQUIRE((offer(uki, image('G', 1)) == DiskUpdateResult::written));
    storage.slots.clear();
    BOOST_TEST((offer(uki, image('G', 2), 2) == DiskUpdateResult::written));
    BOOST_TEST((storage.slots.at(DiskSlot::b).uki == uki));
    BOOST_TEST((storage.slots.at(DiskSlot::b).guest == image('G', 2)));
}

BOOST_AUTO_TEST_CASE(bad_inputs_never_reach_a_slot) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    // Kinds swapped.
    BOOST_TEST((updater->apply(descriptor(guest, proto::HostImageKind::helm_guest, 1),
                               descriptor(uki, proto::HostImageKind::hull, 1), {},
                               {}) == DiskUpdateResult::bad_image));
    // Not in the boot layer.
    BOOST_TEST((updater->apply(descriptor(uki, proto::HostImageKind::hull, 1),
                               descriptor(guest, proto::HostImageKind::helm_guest, 1), {},
                               {}) == DiskUpdateResult::fetch_failed));
    // Bytes that are not the descriptor's.
    layer[digest_of(uki)] = image('U', 7);
    layer[digest_of(guest)] = guest;
    BOOST_TEST((updater->apply(descriptor(uki, proto::HostImageKind::hull, 1),
                               descriptor(guest, proto::HostImageKind::helm_guest, 1), {},
                               {}) == DiskUpdateResult::digest_mismatch));
    // A storage VM descriptor that is another kind's.
    layer[digest_of(uki)] = uki;
    BOOST_TEST((updater->apply(descriptor(uki, proto::HostImageKind::hull, 1),
                               descriptor(guest, proto::HostImageKind::helm_guest, 1),
                               descriptor(guest, proto::HostImageKind::helm_guest, 1),
                               {}) == DiskUpdateResult::bad_image));
    BOOST_TEST(storage.slots.empty());
    BOOST_TEST(efi.vars.count("BootNext") == 0U);
}

BOOST_AUTO_TEST_CASE(a_failed_write_leaves_the_slot_unknown_and_unarmed) {
    BOOST_TEST_REQUIRE((offer(image('U', 1), image('G', 1)) == DiskUpdateResult::written));
    efi.vars.erase("BootNext");
    storage.fail = true;
    BOOST_TEST((offer(image('U', 2), image('G', 2), 2) == DiskUpdateResult::write_failed));
    BOOST_TEST(efi.vars.count("BootNext") == 0U);
    BOOST_TEST(!updater->status()->fallback.has_value());
    // Forgotten across a power cycle too: one descriptor alone is no pair.
    reopen();
    BOOST_TEST(!updater->slot_images(DiskSlot::b).hull.has_value());
}

// storage-vm-nvme task 6: the storage VM image is a third member of the
// slot's set, written, recorded and kept with the pair.
BOOST_AUTO_TEST_CASE(a_storage_vm_image_goes_with_the_pair) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    const auto sv = image('S', 1);
    BOOST_TEST_REQUIRE((offer(uki, guest) == DiskUpdateResult::written));
    BOOST_TEST(storage.slots.at(DiskSlot::b).storage_vm.empty());
    // The same pair with a storage VM image is another set: B again.
    BOOST_TEST((offer(uki, guest, 1, sv) == DiskUpdateResult::written));
    BOOST_TEST((storage.slots.at(DiskSlot::b).storage_vm == sv));
    BOOST_TEST((storage.slots.at(DiskSlot::b).storage_vm_descriptor ==
                descriptor(sv, proto::HostImageKind::storage_vm, 1)));
    BOOST_TEST((offer(uki, guest, 1, sv) == DiskUpdateResult::rearmed));
    power_cycle();
    // Known across the power cycle from the store, all three.
    const auto& b = updater->slot_images(DiskSlot::b);
    BOOST_TEST_REQUIRE(b.storage_vm.has_value());
    BOOST_TEST((b.storage_vm->digest == digest_of(sv)));
    BOOST_TEST((offer(uki, guest, 1, sv) == DiskUpdateResult::current));
    // Dropping it is a change too, but not while B is on trial.
    BOOST_TEST((offer(uki, guest) == DiskUpdateResult::on_trial));
    // Promotion needs keep_image for each of the three.
    BOOST_TEST(updater->keep(digest_of(uki), now).value());
    BOOST_TEST(updater->keep(digest_of(guest), now).value());
    auto st = updater->status().value();
    BOOST_TEST(st.trial);
    BOOST_TEST(!st.storage_vm_kept);
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{2, 4, 0}));
    BOOST_TEST(updater->keep(digest_of(sv), now).value());
    BOOST_TEST(!updater->status()->trial);
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{4, 2, 0}));
    // A slot without one needs only the pair's.
    BOOST_TEST((offer(image('U', 2), image('G', 2), 2) == DiskUpdateResult::written));
    BOOST_TEST(storage.slots.at(DiskSlot::a).storage_vm.empty());
    power_cycle();
    BOOST_TEST(updater->status()->storage_vm_kept);
    BOOST_TEST(updater->keep(digest_of(image('U', 2)), now).value());
    BOOST_TEST(updater->keep(digest_of(image('G', 2)), now).value());
    BOOST_TEST(!updater->status()->trial);
}

BOOST_AUTO_TEST_CASE(service_vm_images_go_with_the_pair) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    const auto khold = image('K', 1);
    const auto s3 = image('S', 1);
    // An S3 image whose descriptor names khold is not the S3 image.
    BOOST_TEST((offer_services(uki, guest, {}, s3, proto::ServiceKind::khold) ==
                DiskUpdateResult::bad_image));
    BOOST_TEST(storage.slots.empty());
    BOOST_TEST_REQUIRE((offer_services(uki, guest, khold, {}) == DiskUpdateResult::written));
    BOOST_TEST((storage.slots.at(DiskSlot::b).service_vm.at(0) == khold));
    BOOST_TEST(storage.slots.at(DiskSlot::b).service_vm.at(1).empty());
    // Adding the S3 image is another set.
    BOOST_TEST((offer_services(uki, guest, khold, s3) == DiskUpdateResult::written));
    BOOST_TEST((storage.slots.at(DiskSlot::b).service_vm.at(1) == s3));
    BOOST_TEST(
        (storage.slots.at(DiskSlot::b).service_vm_descriptor.at(1) ==
         descriptor(s3, proto::HostImageKind::service_vm, 1, proto::ServiceKind::s3_storage)));
    power_cycle();
    // Known across the power cycle, with both service images.
    const auto& b = updater->slot_images(DiskSlot::b);
    BOOST_TEST_REQUIRE(b.service_vm.at(0).has_value());
    BOOST_TEST_REQUIRE(b.service_vm.at(1).has_value());
    BOOST_TEST((b.service_vm.at(1)->service == proto::ServiceKind::s3_storage));
    BOOST_TEST((offer_services(uki, guest, khold, s3) == DiskUpdateResult::current));
    // Promotion needs keep_image for every member.
    BOOST_TEST(updater->keep(digest_of(uki), now).value());
    BOOST_TEST(updater->keep(digest_of(guest), now).value());
    BOOST_TEST(updater->keep(digest_of(khold), now).value());
    auto st = updater->status().value();
    BOOST_TEST(st.trial);
    BOOST_TEST(st.storage_vm_kept);
    BOOST_TEST(!st.service_vms_kept);
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{2, 4, 0}));
    BOOST_TEST(updater->keep(digest_of(s3), now).value());
    BOOST_TEST(!updater->status()->trial);
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{4, 2, 0}));
}

BOOST_AUTO_TEST_CASE(the_running_pair_is_left_alone) {
    const auto uki = image('U', 1);
    const auto guest = image('G', 1);
    BOOST_TEST_REQUIRE((offer(uki, guest) == DiskUpdateResult::written));
    power_cycle();
    BOOST_TEST((offer(uki, guest) == DiskUpdateResult::current));
}

BOOST_AUTO_TEST_SUITE_END()
