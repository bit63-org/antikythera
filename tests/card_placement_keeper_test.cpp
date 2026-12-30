// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 9: helm keeps the newest
// verified card_placement and sets this card's part for its next boot in
// the AkPlacement UEFI variable, which ak-card-init reads
// (card_init_test runs that end).

#define BOOST_TEST_MODULE card_placement_keeper_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "common/build_options.hpp"
#include "helm/card_placement.hpp"
#include "helm/flash.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::CardRunAs;
using helm::PolicyVerdict;

namespace {

constexpr std::uint64_t server = 7;

struct Verifier final : helm::RecordVerifier {
    [[nodiscard]] auto verify(std::span<const std::byte> /*message*/,
                              std::span<const std::byte, proto::ed25519_signature_size> sig,
                              std::uint16_t /*key_id*/) const -> bool override {
        return sig[0] == std::byte{1};
    }
};

struct Efi final : helm::EfiVariables {
    auto read(std::string_view name)
        -> std::expected<std::optional<std::vector<std::byte>>, helm::EfiError> override {
        const auto it = vars.find(std::string{name});
        return it == vars.end() ? std::optional<std::vector<std::byte>>{}
                                : std::optional{it->second};
    }
    auto write(std::string_view name, std::span<const std::byte> data)
        -> std::expected<void, helm::EfiError> override {
        if (fail) {
            return std::unexpected(helm::EfiError::io);
        }
        vars[std::string{name}].assign(data.begin(), data.end());
        return {};
    }
    [[nodiscard]] auto word() const -> std::string {
        const auto& v = vars.at(std::string{helm::placement_variable});
        return {reinterpret_cast<const char*>(v.data()), v.size()};
    }
    std::map<std::string, std::vector<std::byte>> vars;
    bool fail{false};
};

auto record(std::uint64_t version, proto::CardPlacementKind kind, std::string_view control,
            std::string_view data) -> proto::CardPlacement {
    proto::CardPlacement p;
    p.key_id = 1;
    p.server_id = server;
    p.placement_version = version;
    p.placement = kind;
    p.control_serial = proto::identity_text(control);
    p.data_serial = proto::identity_text(data);
    p.signature.fill(std::byte{1});
    return p;
}

auto frame(const proto::CardPlacement& p) -> std::vector<std::byte> {
    return proto::encode_card_placement(p).value();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(keeper, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(each_card_takes_its_part_for_the_next_boot) {
    const Verifier v;
    Efi control_efi;
    Efi data_efi;
    helm::CardPlacementKeeper control{server, proto::identity_text("MT0001"), nullptr, &v,
                                      &control_efi};
    helm::CardPlacementKeeper data{server, proto::identity_text("MT0002"), nullptr, &v, &data_efi};
    const auto split = record(1, proto::CardPlacementKind::split, "MT0001", "MT0002");
    BOOST_TEST((control.offer(split, frame(split)) == PolicyVerdict::kept));
    BOOST_TEST((data.offer(split, frame(split)) == PolicyVerdict::kept));
    BOOST_TEST(control_efi.word() == "control");
    BOOST_TEST(data_efi.word() == "data");
    BOOST_TEST((control.next_boot() == CardRunAs::control));
    BOOST_TEST((helm::read_run_as(data_efi) == CardRunAs::data));

    // Back to combined on the control card: both apply it; the old data
    // card is not named, so its record stays split until it is.
    const auto back = record(2, proto::CardPlacementKind::combined, "MT0001", "");
    BOOST_TEST((control.offer(back, frame(back)) == PolicyVerdict::kept));
    BOOST_TEST(control_efi.word() == "combined");
    BOOST_TEST((data.offer(back, frame(back)) == PolicyVerdict::wrong_card));
    BOOST_TEST(data_efi.word() == "data");
}

// storage-vm-nvme Requirement 19: the host_storage placement runs helm and
// oar-net on the card and oar-blk in host VMs; a build without
// AK_HOST_STORAGE_VM keeps oar-blk on the card and refuses the record.
BOOST_AUTO_TEST_CASE(host_storage_needs_the_storage_vm_build) {
    const Verifier v;
    Efi efi;
    helm::CardPlacementKeeper k{server, proto::identity_text("MT0001"), nullptr, &v, &efi};
    const auto hs = record(1, proto::CardPlacementKind::host_storage, "MT0001", "");
    if (ak::host_storage_vm_built) {
        BOOST_TEST((k.offer(hs, frame(hs)) == PolicyVerdict::kept));
        BOOST_TEST(efi.word() == "host-storage");
        BOOST_TEST((k.next_boot() == CardRunAs::host_storage));
        BOOST_TEST((helm::read_run_as(efi) == CardRunAs::host_storage));
        // Another card is not named by it.
        helm::CardPlacementKeeper other{server, proto::identity_text("MT0002"), nullptr, &v, &efi};
        BOOST_TEST((other.offer(hs, frame(hs)) == PolicyVerdict::wrong_card));
    } else {
        BOOST_TEST((k.offer(hs, frame(hs)) == PolicyVerdict::unsupported));
        BOOST_TEST(!efi.vars.contains(std::string{helm::placement_variable}));
        BOOST_TEST(!k.current().has_value());
    }
    BOOST_TEST((helm::parse_run_as("host-storage") == CardRunAs::host_storage));
    BOOST_TEST(std::string{helm::to_string(PolicyVerdict::unsupported)}.find(
                   "AK_HOST_STORAGE_VM") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(only_newer_verified_records_for_this_server) {
    const Verifier v;
    Efi efi;
    helm::CardPlacementKeeper k{server, proto::identity_text("MT0001"), nullptr, &v, &efi};
    auto p = record(5, proto::CardPlacementKind::split, "MT0001", "MT0002");
    BOOST_TEST((k.offer(p, frame(p)) == PolicyVerdict::kept));
    auto old = record(5, proto::CardPlacementKind::combined, "MT0001", "");
    BOOST_TEST((k.offer(old, frame(old)) == PolicyVerdict::stale));
    auto bad = record(6, proto::CardPlacementKind::combined, "MT0001", "");
    bad.signature.fill(std::byte{2});
    BOOST_TEST((k.offer(bad, frame(bad)) == PolicyVerdict::bad_signature));
    auto other = record(7, proto::CardPlacementKind::combined, "MT0001", "");
    other.server_id = server + 1;
    BOOST_TEST((k.offer(other, frame(other)) == PolicyVerdict::wrong_server));
    auto stranger = record(8, proto::CardPlacementKind::split, "MT0003", "MT0004");
    BOOST_TEST((k.offer(stranger, frame(stranger)) == PolicyVerdict::wrong_card));
    BOOST_TEST(efi.word() == "control");
    BOOST_TEST(k.current()->placement_version == 5U);
    helm::CardPlacementKeeper none{server, proto::identity_text("MT0001"), nullptr, nullptr, &efi};
    BOOST_TEST((none.offer(p, frame(p)) == PolicyVerdict::bad_signature));
}

// Task 12: a new placement may name a new data card, so keeping one
// forgets every data card key helm pinned; other objects stay.
BOOST_AUTO_TEST_CASE(a_new_placement_forgets_the_pinned_data_card_keys) {
    const Verifier v;
    helm::MemoryFlash flash{64 * 1024};
    auto anchor = helm::SoftwareStoreAnchor::ephemeral();
    BOOST_REQUIRE(anchor.has_value());
    auto store = helm::SealedStore::open(flash, **anchor);
    BOOST_REQUIRE(store.has_value());
    const std::vector<std::byte> key(32, std::byte{7});
    BOOST_REQUIRE(store->put("helm.sideband-pin.1", key).has_value());
    BOOST_REQUIRE(store->put("helm.sideband-pin.2", key).has_value());
    BOOST_REQUIRE(store->put("helm.other", key).has_value());
    helm::CardPlacementKeeper k{server, proto::identity_text("MT0001"), &*store, &v, nullptr};
    const auto p = record(1, proto::CardPlacementKind::split, "MT0001", "MT0002");
    BOOST_TEST((k.offer(p, frame(p)) == PolicyVerdict::kept));
    BOOST_TEST(!store->contains("helm.sideband-pin.1"));
    BOOST_TEST(!store->contains("helm.sideband-pin.2"));
    BOOST_TEST(store->contains("helm.other"));
    BOOST_TEST(store->contains(helm::card_placement_object));
    // A refused record forgets nothing.
    BOOST_REQUIRE(store->put("helm.sideband-pin.1", key).has_value());
    BOOST_TEST((k.offer(p, frame(p)) == PolicyVerdict::stale));
    BOOST_TEST(store->contains("helm.sideband-pin.1"));
}

BOOST_AUTO_TEST_CASE(a_failed_variable_write_is_counted) {
    const Verifier v;
    Efi efi;
    efi.fail = true;
    helm::CardPlacementKeeper k{server, proto::identity_text("MT0001"), nullptr, &v, &efi};
    const auto p = record(1, proto::CardPlacementKind::split, "MT0001", "MT0002");
    BOOST_TEST((k.offer(p, frame(p)) == PolicyVerdict::kept));
    BOOST_TEST(k.variable_failures() == 1U);
    BOOST_TEST(!helm::read_run_as(efi).has_value());
}

BOOST_AUTO_TEST_CASE(the_words_and_a_vendor_variable_on_efivarfs) {
    BOOST_TEST((helm::parse_run_as("data") == CardRunAs::data));
    BOOST_TEST(!helm::parse_run_as("split"));
    BOOST_TEST(!helm::parse_run_as("data\n"));
    std::string tmpl =
        (std::filesystem::temp_directory_path() / "card_placement_test.XXXXXX").string();
    BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
    const std::filesystem::path dir{tmpl};
    helm::EfivarfsVariables vars{dir};
    BOOST_TEST(!helm::read_run_as(vars).has_value());
    BOOST_TEST(helm::write_run_as(vars, CardRunAs::control));
    BOOST_TEST(std::filesystem::exists(dir / std::string{helm::placement_variable}));
    BOOST_TEST((helm::read_run_as(vars) == CardRunAs::control));
    BOOST_TEST(helm::write_run_as(vars, CardRunAs::data));  // rewritten in place
    BOOST_TEST((helm::read_run_as(vars) == CardRunAs::data));
    // Names without their own GUID still take the global one.
    BOOST_TEST(
        vars.write("BootNext", std::vector<std::byte>{std::byte{1}, std::byte{0}}).has_value());
    BOOST_TEST(std::filesystem::exists(dir / "BootNext-8be4df61-93ca-11d2-aa0d-00e098032b8c"));
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()
