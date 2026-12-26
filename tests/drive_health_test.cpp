// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Decoding of what the storage VM reads from its NVMe drives' admin
// queues (oar/blk/drive_health.hpp): SMART, Identify Controller, the
// Sanitize Status page, and the decommission sanitize plan.

#define BOOST_TEST_MODULE drive_health_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <ostream>
#include <string_view>
#include <vector>

#include "oar/blk/drive_health.hpp"

namespace blk = ak::oar::blk;

namespace {

auto page(std::size_t n = blk::nvme_log_page_bytes) -> std::vector<std::byte> {
    return std::vector<std::byte>(n);
}

auto put_le(std::vector<std::byte>& b, std::size_t at, std::uint64_t v, std::size_t width) -> void {
    for (std::size_t i = 0; i < width; ++i) {
        b[at + i] = static_cast<std::byte>((v >> (8 * i)) & 0xFFU);
    }
}

auto put_ascii(std::vector<std::byte>& b, std::size_t at, std::size_t width, std::string_view s)
    -> void {
    for (std::size_t i = 0; i < width; ++i) {
        b[at + i] = static_cast<std::byte>(i < s.size() ? s[i] : ' ');
    }
}

}  // namespace

namespace ak::oar::blk {
auto operator<<(std::ostream& os, SanitizeAction a) -> std::ostream& {
    return os << static_cast<int>(a);
}
auto operator<<(std::ostream& os, DriveLogError e) -> std::ostream& {
    return os << static_cast<int>(e);
}
}  // namespace ak::oar::blk

BOOST_AUTO_TEST_CASE(smart_log_fields) {
    auto p = page();
    p[0] =
        std::byte{blk::critical_warning::spare_below_threshold | blk::critical_warning::read_only};
    put_le(p, 1, 310, 2);  // 37 C
    p[3] = std::byte{7};
    p[4] = std::byte{10};
    p[5] = std::byte{104};     // past its rated life
    put_le(p, 32, 123456, 8);  // data units read
    put_le(p, 48, 654321, 8);  // data units written
    put_le(p, 128, 8760, 8);   // power on hours
    put_le(p, 144, 3, 8);      // unsafe shutdowns
    put_le(p, 160, 2, 8);      // media errors
    put_le(p, 176, 9, 8);      // error log entries
    auto log = blk::decode_smart_log(p);
    BOOST_TEST_REQUIRE(log.has_value());
    BOOST_TEST(log->critical_warning == 0x09);
    BOOST_TEST(log->temperature_kelvin == 310);
    BOOST_TEST(log->available_spare == 7);
    BOOST_TEST(log->spare_threshold == 10);
    BOOST_TEST(log->percentage_used == 104);
    BOOST_TEST(log->data_units_read == 123456U);
    BOOST_TEST(log->data_units_written == 654321U);
    BOOST_TEST(log->power_on_hours == 8760U);
    BOOST_TEST(log->unsafe_shutdowns == 3U);
    BOOST_TEST(log->media_errors == 2U);
    BOOST_TEST(log->error_log_entries == 9U);
}

BOOST_AUTO_TEST_CASE(smart_counters_saturate_at_64_bits) {
    auto p = page();
    put_le(p, 32, 5, 8);
    put_le(p, 40, 1, 8);  // high half of data units read
    auto log = blk::decode_smart_log(p);
    BOOST_TEST_REQUIRE(log.has_value());
    BOOST_TEST(log->data_units_read == std::numeric_limits<std::uint64_t>::max());
    BOOST_TEST(log->data_units_written == 0U);
}

BOOST_AUTO_TEST_CASE(short_pages_are_refused) {
    const auto short_page = page(blk::nvme_log_page_bytes - 1);
    BOOST_TEST(blk::decode_smart_log(short_page).error() == blk::DriveLogError::truncated);
    BOOST_TEST(blk::decode_sanitize_status(short_page).error() == blk::DriveLogError::truncated);
    BOOST_TEST(blk::decode_controller_identity(page(blk::nvme_identify_bytes - 1)).error() ==
               blk::DriveLogError::truncated);
}

BOOST_AUTO_TEST_CASE(identity_strings_are_trimmed_and_printable) {
    auto d = page(blk::nvme_identify_bytes);
    put_le(d, 0, 0x144D, 2);
    put_ascii(d, 4, 20, "S5GXNX0R123456");
    put_ascii(d, 24, 40, "Samsung SSD 980 PRO 1TB");
    put_ascii(d, 64, 8, "5B2QGXA7");
    d[30] = std::byte{0x07};  // a bell in the model
    d[62] = std::byte{0};     // NUL padding at the end
    put_le(d, 328, 0x5, 4);   // crypto erase and overwrite
    auto id = blk::decode_controller_identity(d);
    BOOST_TEST_REQUIRE(id.has_value());
    BOOST_TEST(id->pci_vendor == 0x144D);
    BOOST_TEST(id->serial == "S5GXNX0R123456");
    BOOST_TEST(id->model == "Samsun? SSD 980 PRO 1TB");
    BOOST_TEST(id->firmware == "5B2QGXA7");
    BOOST_TEST(id->sanitize.crypto_erase);
    BOOST_TEST(!id->sanitize.block_erase);
    BOOST_TEST(id->sanitize.overwrite);
}

BOOST_AUTO_TEST_CASE(plan_is_crypto_then_block_and_overwrite_only_alone) {
    using A = blk::SanitizeAction;
    BOOST_TEST(blk::sanitize_plan({.crypto_erase = true, .block_erase = true, .overwrite = true}) ==
                   (std::vector<A>{A::crypto_erase, A::block_erase}),
               boost::test_tools::per_element());
    BOOST_TEST(
        blk::sanitize_plan({.crypto_erase = false, .block_erase = true, .overwrite = true}) ==
            (std::vector<A>{A::block_erase}),
        boost::test_tools::per_element());
    BOOST_TEST(
        blk::sanitize_plan({.crypto_erase = false, .block_erase = false, .overwrite = true}) ==
            (std::vector<A>{A::overwrite}),
        boost::test_tools::per_element());
    BOOST_TEST(blk::sanitize_plan({}).empty());
}

BOOST_AUTO_TEST_CASE(sanitize_status_fields) {
    auto p = page();
    put_le(p, 0, 0x8000, 2);  // half way
    put_le(p, 2, 0x0102, 2);  // in progress, global data erased
    put_le(p, 4, 0x4, 4);     // a crypto erase
    auto s = blk::decode_sanitize_status(p);
    BOOST_TEST_REQUIRE(s.has_value());
    BOOST_TEST(s->progress == 0x8000);
    BOOST_TEST((s->state == blk::SanitizeState::in_progress));
    BOOST_TEST(s->global_data_erased);
    BOOST_TEST(s->action() == 4);

    put_le(p, 2, 0x0005, 2);  // no such state
    BOOST_TEST(blk::decode_sanitize_status(p).error() == blk::DriveLogError::bad_state);
}
