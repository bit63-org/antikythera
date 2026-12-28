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
#include "test_support.hpp"

namespace {

using ak::hull::NvmeAdmin;
using ak::hull::NvmeAdminError;
namespace nvme = ak::hull::nvme;
namespace blk = ak::oar::blk;

constexpr std::uint64_t iova = 0x4000'0000;

class ModelNvme final : public ak::hull::HostFunction {
public:
    std::vector<std::byte> window = std::vector<std::byte>(nvme::window_bytes);
    // CAP: MQES 63, TO 1 (500 ms), DSTRD 0, CSS NVM, MPSMIN 0.
    std::uint64_t cap = 63U | (1ULL << 24U) | (1ULL << 37U);
    std::uint32_t cc = 0;
    std::uint32_t csts = 0;
    std::uint32_t aqa = 0;
    std::uint64_t asq = 0;
    std::uint64_t acq = 0;
    std::string serial = "SN-0042";
    std::uint32_t sanicap = 0x3;  // crypto erase | block erase
    bool ignore_enable = false;
    bool drop_commands = false;
    bool wrong_cid = false;
    std::uint16_t fail_status = 0;
    // Sanitize: polls of the status page until it finishes.
    int sanitize_polls_left = -1;
    std::uint32_t sanitize_dw10 = 0;
    std::vector<std::uint8_t> opcodes;

    [[nodiscard]] auto config_read(std::uint32_t, std::size_t)
        -> std::optional<std::uint32_t> override {
        return 0;
    }
    [[nodiscard]] auto config_write(std::uint32_t, std::size_t, std::uint32_t) -> bool override {
        return true;
    }
    [[nodiscard]] auto bar_read(std::uint8_t bar, std::uint64_t off, std::size_t width)
        -> std::optional<std::uint64_t> override {
        if (bar != 0 || width != 4) {
            return std::nullopt;
        }
        switch (off) {
            case nvme::reg_cap:
                return cap & 0xFFFF'FFFFU;
            case nvme::reg_cap + 4:
                return cap >> 32U;
            case nvme::reg_cc:
                return cc;
            case nvme::reg_csts:
                return csts;
            default:
                return 0;
        }
    }
    [[nodiscard]] auto bar_write(std::uint8_t bar, std::uint64_t off, std::size_t width,
                                 std::uint64_t value) -> bool override {
        if (bar != 0 || width != 4) {
            return false;
        }
        const auto v = static_cast<std::uint32_t>(value);
        if (off == nvme::reg_cc) {
            cc = v;
            if ((v & 1U) == 0) {
                csts &= ~1U;
                sq_head = 0;
                cq_tail = 0;
                phase = true;
            } else if (!ignore_enable) {
                csts |= 1U;
            }
        } else if (off == nvme::reg_aqa) {
            aqa = v;
        } else if (off == nvme::reg_asq) {
            asq = (asq & ~0xFFFF'FFFFULL) | v;
        } else if (off == nvme::reg_asq + 4) {
            asq = (asq & 0xFFFF'FFFFULL) | (std::uint64_t{v} << 32U);
        } else if (off == nvme::reg_acq) {
            acq = (acq & ~0xFFFF'FFFFULL) | v;
        } else if (off == nvme::reg_acq + 4) {
            acq = (acq & 0xFFFF'FFFFULL) | (std::uint64_t{v} << 32U);
        } else if (off == nvme::doorbell_base) {
            process(v);
        }
        return true;
    }
    [[nodiscard]] auto dma() -> ak::hull::DmaWindow override {
        return {.memory = window, .iova = iova};
    }
    [[nodiscard]] auto irq_fd() const noexcept -> int override { return -1; }

private:
    std::uint16_t sq_head = 0;
    std::uint16_t cq_tail = 0;
    bool phase = true;

    auto at(std::uint64_t addr) -> std::byte* {
        BOOST_REQUIRE(addr >= iova && addr - iova < window.size());
        return window.data() + (addr - iova);
    }
    auto get32(std::byte* p, std::size_t off) -> std::uint32_t {
        std::uint32_t v = 0;
        std::memcpy(&v, p + off, 4);
        return v;
    }
    auto process(std::uint32_t tail) -> void {
        const std::uint16_t depth = static_cast<std::uint16_t>((aqa & 0xFFFU) + 1U);
        while (sq_head != tail) {
            auto* e = at(asq + (std::uint64_t{sq_head} * nvme::sq_entry));
            sq_head = static_cast<std::uint16_t>((sq_head + 1U) % depth);
            const auto dw0 = get32(e, 0);
            const auto opcode = static_cast<std::uint8_t>(dw0 & 0xFFU);
            auto cid = static_cast<std::uint16_t>(dw0 >> 16U);
            opcodes.push_back(opcode);
            std::uint64_t prp1 = 0;
            std::memcpy(&prp1, e + 24, 8);
            const auto cdw10 = get32(e, 40);
            std::uint16_t status = fail_status;
            if (status == 0 && opcode == nvme::opcode_identify && (cdw10 & 0xFFU) == 1) {
                auto* d = at(prp1);
                std::memset(d, 0, nvme::page);
                d[0] = std::byte{0x86};
                d[1] = std::byte{0x80};
                std::memset(d + 4, ' ', 20);
                std::memcpy(d + 4, serial.data(), std::min<std::size_t>(serial.size(), 20));
                std::memcpy(d + 328, &sanicap, 4);
            } else if (status == 0 && opcode == nvme::opcode_get_log_page &&
                       (cdw10 & 0xFFU) == nvme::log_sanitize_status) {
                auto* d = at(prp1);
                std::uint16_t progress = 0xFFFF;
                std::uint16_t sstat = 0;
                if (sanitize_polls_left > 0) {
                    --sanitize_polls_left;
                    progress = 0x8000;
                    sstat = 2;
                } else if (sanitize_polls_left == 0) {
                    sstat = 1 | (1U << 8U);
                }
                std::memcpy(d, &progress, 2);
                std::memcpy(d + 2, &sstat, 2);
                std::memcpy(d + 4, &sanitize_dw10, 4);
            } else if (status == 0 && opcode == nvme::opcode_sanitize) {
                sanitize_dw10 = cdw10;
                sanitize_polls_left = 2;
            } else if (status == 0) {
                status = 0x1;  // invalid opcode
            }
            if (drop_commands) {
                continue;
            }
            if (wrong_cid) {
                ++cid;
            }
            auto* c = at(acq + (std::uint64_t{cq_tail} * nvme::cq_entry));
            const std::uint32_t dw3 =
                cid | (phase ? 1U << 16U : 0U) | (std::uint32_t{status} << 17U);
            std::memset(c, 0, 12);
            std::memcpy(c + 12, &dw3, 4);
            cq_tail = static_cast<std::uint16_t>((cq_tail + 1U) % depth);
            if (cq_tail == 0) {
                phase = !phase;
            }
        }
    }
};

auto fast() -> NvmeAdmin::Options {
    return {.command_timeout = std::chrono::milliseconds{50},
            .max_ready = std::chrono::milliseconds{50},
            .poll = std::chrono::microseconds{0}};
}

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
