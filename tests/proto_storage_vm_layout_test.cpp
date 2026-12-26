// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 9: the storage VM's PCI slots and the
// window record hull leaves in a function's doorbell page.

#define BOOST_TEST_MODULE proto_storage_vm_layout_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "proto/storage_vm_layout.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;

BOOST_AUTO_TEST_CASE(slots_follow_the_segments, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST((proto::storage_vm_window_slot(1) == proto::PciSlot{.segment = 1, .device = 1}));
    BOOST_TEST((proto::storage_vm_window_slot(31) == proto::PciSlot{.segment = 1, .device = 31}));
    BOOST_TEST((proto::storage_vm_window_slot(32) == proto::PciSlot{.segment = 2, .device = 1}));
    BOOST_TEST((proto::storage_vm_window_slot(62) == proto::PciSlot{.segment = 2, .device = 31}));
    BOOST_TEST((proto::storage_vm_doorbell_slot(0) == proto::PciSlot{.segment = 3, .device = 1}));
    BOOST_TEST((proto::storage_vm_doorbell_slot(31) == proto::PciSlot{.segment = 4, .device = 1}));
    BOOST_TEST(proto::storage_vm_controller_port(5) == 4101U);
}

BOOST_AUTO_TEST_CASE(a_record_round_trips, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::vector<std::uint32_t> windows{3, 1, 62};
    auto page = proto::encode_window_record(windows);
    BOOST_TEST_REQUIRE(page.size() == proto::window_record_size);
    BOOST_TEST(std::to_integer<char>(page[0]) == 'A');
    BOOST_TEST(std::to_integer<char>(page[3]) == 'R');
    // A whole doorbell page reads the same: the rest is not the record's.
    page.resize(0x4000, std::byte{0x5A});
    auto r = proto::decode_window_record(page);
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(*r == windows);
}

BOOST_AUTO_TEST_CASE(bad_lists_have_no_record, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(proto::encode_window_record({}).empty());
    BOOST_TEST(proto::encode_window_record(std::vector<std::uint32_t>{0}).empty());
    BOOST_TEST(proto::encode_window_record(std::vector<std::uint32_t>{63}).empty());
    BOOST_TEST(proto::encode_window_record(std::vector<std::uint32_t>{4, 4}).empty());
    BOOST_TEST(proto::encode_window_record(std::vector<std::uint32_t>(17, 1)).empty());
}

BOOST_AUTO_TEST_CASE(bad_records_are_refused, *boost::unit_test::timeout(unit_timeout_seconds)) {
    using E = proto::WindowRecordError;
    const auto good = proto::encode_window_record(std::vector<std::uint32_t>{1, 2});
    const auto refused = [](std::vector<std::byte> page) {
        auto r = proto::decode_window_record(page);
        return r ? std::optional<E>{} : std::optional<E>{r.error()};
    };
    BOOST_TEST((refused({good.begin(), good.end() - 1}) == E::truncated));
    BOOST_TEST((refused(std::vector<std::byte>(proto::window_record_size)) == E::empty));
    auto p = good;
    p[0] = std::byte{'X'};
    BOOST_TEST((refused(p) == E::bad_magic));
    p = good;
    p[4] = std::byte{2};
    BOOST_TEST((refused(p) == E::bad_version));
    p = good;
    p[6] = std::byte{0};
    BOOST_TEST((refused(p) == E::bad_count));
    p[6] = std::byte{17};
    BOOST_TEST((refused(p) == E::bad_count));
    p = good;
    p[12] = std::byte{1};  // windows 1, 1
    BOOST_TEST((refused(p) == E::bad_window));
    p = good;
    p[8] = std::byte{63};
    BOOST_TEST((refused(p) == E::bad_window));
    p = good;
    p[16] = std::byte{1};  // a third window past count
    BOOST_TEST((refused(p) == E::trailing_bytes));
}
