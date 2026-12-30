// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// hull's NVMe admin queue (hull/nvme_admin.hpp, hull-host-agent task 12)
// against a model controller behind the HostFunction seam: it reads
// submission entries from the DMA window, writes completions with the
// phase bit, and answers Identify, Get Log Page (Sanitize Status) and
// Sanitize as a drive does.

#define BOOST_TEST_MODULE nvme_admin_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "hull/nvme_admin.hpp"
#include "hull/pci_function.hpp"
#include "nvme_model.hpp"
#include "test_support.hpp"

namespace {

using namespace ak::test::nvme_model;  // NOLINT(google-build-using-namespace)

}  // namespace

BOOST_AUTO_TEST_SUITE(nvme_admin, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(reads_the_serial_and_leaves_the_controller_disabled) {
    ModelNvme m;
    m.cc = 1;  // left enabled by whatever ran before
    m.csts = 1;
    const auto s = ak::hull::read_drive_serial(m, fast());
    BOOST_TEST_REQUIRE(s.has_value());
    BOOST_TEST(*s == "SN-0042");
    BOOST_TEST((m.cc & 1U) == 0U);
    BOOST_TEST(m.aqa == ((7U << 16U) | 7U));
    BOOST_TEST(m.asq == iova);
    BOOST_TEST(m.acq == iova + nvme::page);
    BOOST_TEST(((m.cc >> 16U) & 0xFU) == 6U);
    BOOST_TEST(((m.cc >> 20U) & 0xFU) == 4U);
}

BOOST_AUTO_TEST_CASE(wraps_the_queues_and_flips_the_phase) {
    ModelNvme m;
    NvmeAdmin a{m, fast()};
    BOOST_TEST_REQUIRE(a.enable().has_value());
    for (int i = 0; i < 3 * nvme::queue_depth; ++i) {
        const auto id = a.identify_controller();
        BOOST_TEST_REQUIRE(id.has_value(), i);
        BOOST_TEST(id->serial == "SN-0042");
        BOOST_TEST(id->sanitize.crypto_erase);
    }
}

// storage-vm-nvme Requirement 20.4: what hull compares before and after
// a tenant held a direct drive.
BOOST_AUTO_TEST_CASE(reads_the_firmware_slot_and_capacity) {
    ModelNvme m;
    m.tnvmcap = 3840ULL * 1000 * 1000 * 1000;
    m.active_slot = 0x12;  // the next reset's slot in bits 6:4 is not this one
    NvmeAdmin a{m, fast()};
    BOOST_TEST_REQUIRE(a.enable().has_value());
    const auto id = a.identify_controller();
    BOOST_TEST_REQUIRE(id.has_value());
    BOOST_TEST(id->model == "AK Model NVMe");
    BOOST_TEST(id->firmware == "1.0");
    BOOST_TEST(id->total_bytes == m.tnvmcap);
    const auto slot = a.active_firmware_slot();
    BOOST_TEST_REQUIRE(slot.has_value());
    BOOST_TEST(*slot == 2U);
    m.active_slot = 0;  // no active slot: not a drive hull can trust
    BOOST_TEST((a.active_firmware_slot().error() == ak::hull::NvmeAdminError::bad_data));
}

BOOST_AUTO_TEST_CASE(runs_a_sanitize_and_follows_its_status) {
    ModelNvme m;
    NvmeAdmin a{m, fast()};
    BOOST_TEST_REQUIRE(a.enable().has_value());
    BOOST_TEST_REQUIRE(a.start_sanitize(blk::SanitizeAction::crypto_erase).has_value());
    BOOST_TEST(m.sanitize_dw10 == 4U);
    int polls = 0;
    for (;;) {
        const auto s = a.sanitize_status();
        BOOST_TEST_REQUIRE(s.has_value());
        ++polls;
        if (s->state != blk::SanitizeState::in_progress) {
            BOOST_TEST((s->state == blk::SanitizeState::succeeded));
            BOOST_TEST(s->action() == 4U);
            BOOST_TEST(s->global_data_erased);
            break;
        }
        BOOST_TEST_REQUIRE(polls < 10);
    }
    BOOST_TEST(polls == 3);
    BOOST_TEST_REQUIRE(a.start_sanitize(blk::SanitizeAction::overwrite).has_value());
    BOOST_TEST(m.sanitize_dw10 == (3U | (1U << 4U)));
}

BOOST_AUTO_TEST_CASE(reports_failures) {
    {
        ModelNvme m;
        m.cap &= ~(1ULL << 37U);
        BOOST_TEST((ak::hull::read_drive_serial(m, fast()).error() == NvmeAdminError::not_nvme));
    }
    {
        ModelNvme m;
        m.cap = ~0ULL;  // gone from the bus
        BOOST_TEST((ak::hull::read_drive_serial(m, fast()).error() == NvmeAdminError::not_nvme));
    }
    {
        ModelNvme m;
        m.ignore_enable = true;
        BOOST_TEST((ak::hull::read_drive_serial(m, fast()).error() == NvmeAdminError::timeout));
        BOOST_TEST((m.cc & 1U) == 0U);
    }
    {
        ModelNvme m;
        m.drop_commands = true;
        BOOST_TEST((ak::hull::read_drive_serial(m, fast()).error() == NvmeAdminError::timeout));
    }
    {
        ModelNvme m;
        m.wrong_cid = true;
        BOOST_TEST((ak::hull::read_drive_serial(m, fast()).error() == NvmeAdminError::bad_data));
    }
    {
        ModelNvme m;
        m.fail_status = 0x0B;
        NvmeAdmin a{m, fast()};
        BOOST_TEST_REQUIRE(a.enable().has_value());
        BOOST_TEST((a.identify_controller().error() == NvmeAdminError::command));
        BOOST_TEST(a.status() == 0x0BU);
    }
    {
        ModelNvme m;
        m.window.resize(nvme::window_bytes - 1);
        BOOST_TEST((ak::hull::read_drive_serial(m, fast()).error() == NvmeAdminError::window));
    }
    {
        ModelNvme m;
        NvmeAdmin a{m, fast()};
        BOOST_TEST((a.identify_controller().error() == NvmeAdminError::not_enabled));
    }
}

BOOST_AUTO_TEST_SUITE_END()
